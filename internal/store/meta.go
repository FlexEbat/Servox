package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
	"modernc.org/sqlite"
)

// A store receives sealed values and callbacks, never a master key or plaintext.
type KeyCheck interface {
	NewCheck(previous string) (string, error)
	ReadCheck(string) (string, bool)
}

var ErrWrongKey = errors.New("wrong master key")
var ErrOpaqueOIDC = errors.New("cannot rotate a sealed OIDC configuration of an unrecognized format; data is unchanged")

// Permit only the documented singleton ciphertext field. Use json_tree's
// structural parent and key, not its presentation-dependent quoted full key.
const knownOIDCRoot = `json_type(s.value,'$.format')='integer' AND json_extract(s.value,'$.format')=1 AND json_type(s.value,'$.generation')='text' AND json_type(s.value,'$.config')='object' AND NOT EXISTS(SELECT key FROM json_each(s.value) GROUP BY key HAVING COUNT(*)<>1)`
const opaqueOIDC = `SELECT 1 FROM setting AS s,json_tree(s.value) AS j WHERE s.key='oidc' AND j.type='text' AND j.atom GLOB 'v[0-9]*:*' AND NOT(COALESCE((` + knownOIDCRoot + `),0) AND j.path='$' AND j.key='client_secret_enc')`

// ManagedOpen holds a shared directory lock for serving, and an exclusive one
// for offline rekey. An old-key process cannot resume writes after rotation.
func ManagedOpen(dir string, rotate bool) (*Store, error) {
	return managedOpen(dir, rotate, rotate)
}

// OpenExisting shares the service lock but never creates a missing data directory
// or database. Owner policy changes must target a previously initialized installation.
func OpenExisting(dir string) (*Store, error) { return managedOpen(dir, false, true) }

func managedOpen(dir string, rotate, existing bool) (*Store, error) {
	abs, e := filepath.Abs(dir)
	if e != nil {
		return nil, e
	}
	if !existing {
		if e = os.MkdirAll(abs, 0700); e != nil {
			return nil, e
		}
	}
	f, e := os.OpenFile(abs, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0) // #nosec G304 -- Open only the configured directory; its identity, mode and owner are checked below.
	if e != nil {
		return nil, e
	}
	s := &Store{dir: abs, guard: f}
	failed := func(err error) (*Store, error) { _ = f.Close(); return nil, err }
	anchor, e := s.checkedDir()
	if e != nil {
		return failed(e)
	}
	lock := unix.LOCK_SH
	if existing {
		names := []string{"main.db"}
		if !rotate {
			names = append(names, "metrics.db")
		}
		for _, name := range names {
			info, e := os.Lstat(filepath.Join(anchor, name))
			if e != nil || !info.Mode().IsRegular() || info.Size() == 0 {
				return failed(errors.New("existing " + name + " is required"))
			}
		}
	}
	if rotate {
		lock = unix.LOCK_EX
	}
	if e = unix.Flock(int(f.Fd()), lock|unix.LOCK_NB); e != nil {
		return failed(errors.New("data directory in use; stop Servox before rotating the master key"))
	} // #nosec G115 -- Linux file descriptors fit in int.
	if e = s.openDatabases(anchor, existing && !rotate); e != nil {
		return failed(e)
	}
	return s, nil
}

func privateDir(info os.FileInfo, owner int) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.IsDir() && info.Mode().Perm() == 0700 && int(stat.Uid) == owner
}

// Use the held Linux directory descriptor for every SQLite/backup reopen. The
// configured name is only for identity checks and operator-facing receipts.
func (s *Store) checkedDir() (string, error) {
	held, e := s.guard.Stat()
	if e != nil {
		return "", e
	}
	named, e := os.Lstat(s.dir)
	if e != nil || !os.SameFile(held, named) || !privateDir(held, os.Geteuid()) {
		return "", errors.New("data directory must remain the same private directory owned by the service user (mode 0700)")
	}
	return "/proc/self/fd/" + strconv.FormatUint(uint64(s.guard.Fd()), 10), nil
}

const readCheck = "SELECT value FROM meta WHERE key='master_key_check'"
const writeCheck = "INSERT INTO meta(key,value) VALUES('master_key_check',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value"

// The frozen encrypted columns and the sealed recovery HMAC key, never user-supplied identifiers.
const sealedRows = `SELECT 'user.totp_secret_enc' AS purpose,id,totp_secret_enc AS val FROM user WHERE totp_secret_enc<>''
 UNION ALL SELECT 'server_credential.private_key_enc',server_id,private_key_enc FROM server_credential WHERE private_key_enc<>''
 UNION ALL SELECT 'variable.value_enc',id,value_enc FROM variable WHERE value_enc<>''
 UNION ALL SELECT 'channel.config_enc',id,config_enc FROM channel WHERE config_enc<>''
 UNION ALL SELECT 'ansible_project.git_key_enc',id,git_key_enc FROM ansible_project WHERE git_key_enc<>''
 UNION ALL SELECT 'ansible_project.vault_password_enc',id,vault_password_enc FROM ansible_project WHERE vault_password_enc<>''
 UNION ALL SELECT 'oidc.client_secret_enc',0,json_extract(s.value,'$.client_secret_enc') FROM setting AS s WHERE s.key='oidc' AND (` + knownOIDCRoot + `) AND json_type(s.value,'$.client_secret_enc')='text' AND json_extract(s.value,'$.client_secret_enc')<>''
 UNION ALL SELECT 'meta.recovery_hmac',0,value FROM meta WHERE key='recovery_hmac'`

// VerifyKey authenticates the established key without initializing a missing
// check value. The held shared lock excludes an offline rotation.
func (s *Store) VerifyKey(ctx context.Context, key KeyCheck) error {
	if _, e := s.checkedDir(); e != nil {
		return e
	}
	v, found, e := s.GetMeta(ctx, "master_key_check")
	if e != nil {
		return e
	}
	if !found {
		return ErrWrongKey
	}
	if _, ok := key.ReadCheck(v); !ok {
		return ErrWrongKey
	}
	return nil
}

func (s *Store) CheckKey(ctx context.Context, key KeyCheck) error {
	if _, err := s.checkedDir(); err != nil {
		return err
	}
	return s.Tx(ctx, func(tx *Tx) error {
		var v string
		e := tx.db.QueryRowContext(ctx, readCheck).Scan(&v)
		switch {
		case e == nil:
			if _, ok := key.ReadCheck(v); !ok {
				return ErrWrongKey
			}
			return nil
		case !errors.Is(e, sql.ErrNoRows):
			return e
		}
		// Only an empty or pre-secrets store may acquire its first check value.
		var existing bool
		if e = tx.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM ("+sealedRows+")) OR EXISTS("+opaqueOIDC+") OR EXISTS(SELECT 1 FROM user WHERE password_hash<>'') OR EXISTS(SELECT 1 FROM session) OR EXISTS(SELECT 1 FROM recovery_code) OR EXISTS(SELECT 1 FROM meta WHERE key IN ('setup_active','setup_spent') AND value<>'')").Scan(&existing); e != nil {
			return e
		}
		if existing {
			return ErrWrongKey
		}
		v, e = key.NewCheck("")
		if e != nil {
			return e
		}
		_, e = tx.db.ExecContext(ctx, writeCheck, v)
		return e
	})
}

// backupMain uses the driver's online backup interface, not a byte copy of
// main.db. A second connection reads the committed snapshot while the rotation
// transaction holds SQLite's write reservation. Publish only a finished file.
type ownedSnapshot struct {
	path     string
	identity os.FileInfo
}

func recoveryPath(dir, generation string) string {
	id := sha256.Sum256([]byte(generation))
	return filepath.Join(dir, "main-before-rekey-"+hex.EncodeToString(id[:])+".db")
}
func backupMain(ctx context.Context, dir, generation string) (ownedSnapshot, error) {
	// Existing recovery state wins even when there is not enough space for a
	// second backup. Lstat never follows a previously created entry. Publication
	// still uses an atomic no-replace link if another writer wins after this check.
	dest := recoveryPath(dir, generation)
	if _, e := os.Lstat(dest); e == nil {
		return ownedSnapshot{path: dest}, os.ErrExist
	} else if !errors.Is(e, os.ErrNotExist) {
		return ownedSnapshot{}, e
	}
	f, e := os.CreateTemp(dir, ".servox-rekey-*.tmp")
	if e != nil {
		return ownedSnapshot{}, e
	}
	defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }()
	target := (&url.URL{Scheme: "file", Path: f.Name()}).String()
	if e = copyOnline(ctx, dir, target); e != nil {
		return ownedSnapshot{}, e
	}
	return publishSnapshot(ctx, dir, f, target, generation)
}
func copyOnline(ctx context.Context, dir, target string) error {
	source, e := openFile(filepath.Join(dir, "main.db"))
	if e != nil {
		return e
	}
	defer func() { _ = source.Close() }()
	conn, e := source.Conn(ctx)
	if e != nil {
		return e
	}
	defer func() { _ = conn.Close() }()
	return conn.Raw(func(raw any) error {
		engine := raw.(interface {
			NewBackup(string) (*sqlite.Backup, error)
		})
		b, e := engine.NewBackup(target)
		if e != nil {
			return e
		}
		_, step := b.Step(-1)
		return errors.Join(step, b.Finish())
	})
}
func publishSnapshot(ctx context.Context, dir string, f *os.File, target, generation string) (ownedSnapshot, error) {
	if e := verifySnapshot(ctx, target); e != nil {
		return ownedSnapshot{}, e
	}
	info, statErr := f.Stat()
	if e := errors.Join(statErr, f.Chmod(0600), f.Sync()); e != nil {
		return ownedSnapshot{}, e
	}
	// One archive name per sealed key generation. An unconfirmed previous
	// attempt or an unrelated file at that name must never be overwritten.
	finished := recoveryPath(dir, generation)
	if e := os.Link(f.Name(), finished); e != nil {
		if errors.Is(e, os.ErrExist) {
			return ownedSnapshot{path: finished}, e
		}
		return ownedSnapshot{}, e
	}
	return ownedSnapshot{path: finished, identity: info}, syncDirectory(dir)
}

// Only a confirmed database rollback permits removing a snapshot produced by
// this call. The fd-anchored parent is private and the inode must still match.
func (b ownedSnapshot) discard() bool {
	if b.identity == nil {
		return false
	}
	current, e := os.Lstat(b.path)
	if e != nil || !os.SameFile(current, b.identity) {
		return false
	}
	return os.Remove(b.path) == nil && syncDirectory(filepath.Dir(b.path)) == nil
}
func syncDirectory(path string) error {
	d, e := os.OpenFile(path+"/.", os.O_RDONLY|unix.O_DIRECTORY, 0) // #nosec G304 -- Production passes the held directory descriptor via procfs.
	if e != nil {
		return e
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
func verifySnapshot(ctx context.Context, uri string) error {
	// This is our private, still-unpublished backup. SQLite can skip CHECK
	// constraint verification on a read-only connection; mode=rw never creates
	// a missing file and the only statement below is the integrity query.
	check, e := sql.Open("sqlite", uri+"?mode=rw")
	if e != nil {
		return e // servox-cov:uncovered: The SQLite driver is registered at initialization and the URI is built from a URL.
	}
	defer func() { _ = check.Close() }()
	var result string
	if e = check.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); e != nil {
		return e
	}
	if result != "ok" {
		return errors.New("backup integrity check failed")
	}
	return nil
}

type replacement struct {
	P  string
	ID int64
	V  string
}
type Rewrap func(purpose string, id int64, sealed string) (string, error)

// Rekey copies ciphertext only through the store interface. Every next value
// and the key check are committed together; no SQL operation runs per row.
func (s *Store) Rekey(ctx context.Context, old, next KeyCheck, wrap Rewrap) (string, error) {
	dir, dirErr := s.checkedDir()
	if dirErr != nil {
		return "", dirErr
	}
	var backup ownedSnapshot
	rolledBack, e := s.rekeyTransaction(ctx, func(tx *Tx) error {
		// Acquire a write reservation before checking or backing up the snapshot.
		if _, e := tx.db.ExecContext(ctx, "UPDATE meta SET value=value WHERE key='master_key_check'"); e != nil {
			return e
		}
		var check string
		if e := tx.db.QueryRowContext(ctx, readCheck).Scan(&check); e != nil {
			if errors.Is(e, sql.ErrNoRows) {
				return ErrWrongKey
			}
			return e
		}
		prior, isNew := next.ReadCheck(check)
		_, isOld := old.ReadCheck(check)
		if isNew {
			if isOld {
				return nil
			}
			if previous, valid := old.ReadCheck(prior); valid && previous == "" {
				return nil
			}
			return ErrWrongKey
		}
		if !isOld {
			return ErrWrongKey
		}
		var opaque bool
		if e := tx.db.QueryRowContext(ctx, "SELECT EXISTS("+opaqueOIDC+")").Scan(&opaque); e != nil {
			return e
		}
		if opaque {
			return ErrOpaqueOIDC
		}
		var e error
		backup, e = backupMain(ctx, dir, check)
		if e != nil {
			return e
		}
		changes, e := rotations(ctx, tx.db, wrap)
		if e != nil {
			return e
		}
		// Only primitives are marshalled; the JSON contains no decrypted secrets.
		payload, _ := json.Marshal(changes)
		if _, e = tx.db.ExecContext(ctx, `CREATE TEMP TABLE rekey_values AS SELECT json_extract(value,'$.P') AS p,json_extract(value,'$.ID') AS id,json_extract(value,'$.V') AS v FROM json_each(?)`, string(payload)); e != nil {
			return e
		}
		if _, e = tx.db.ExecContext(ctx, applyRekey); e != nil {
			return e
		}
		if _, e := s.checkedDir(); e != nil {
			return e
		}
		previous, e := old.NewCheck("")
		if e != nil {
			return e
		}
		check, e = next.NewCheck(previous)
		if e != nil {
			return e
		}
		_, e = tx.db.ExecContext(ctx, writeCheck, check)
		return e
	})
	if backup.path == "" || rolledBack && backup.discard() {
		return "", e
	}
	return filepath.Join(s.dir, filepath.Base(backup.path)), e
}
func rotations(ctx context.Context, tx *sql.Tx, wrap Rewrap) ([]replacement, error) {
	rows, e := tx.QueryContext(ctx, sealedRows)
	if e != nil {
		return nil, e
	}
	defer func() { _ = rows.Close() }()
	changes := []replacement{}
	for rows.Next() {
		var r replacement
		var old string
		if e = rows.Scan(&r.P, &r.ID, &old); e != nil {
			return nil, e
		}
		r.V, e = wrap(r.P, r.ID, old)
		if e != nil {
			return nil, e
		}
		changes = append(changes, r)
	}
	return changes, rows.Err()
}

const applyRekey = `UPDATE user AS t SET totp_secret_enc=r.v FROM rekey_values AS r WHERE r.p='user.totp_secret_enc' AND r.id=t.id;
UPDATE server_credential AS t SET private_key_enc=r.v FROM rekey_values AS r WHERE r.p='server_credential.private_key_enc' AND r.id=t.server_id;
UPDATE variable AS t SET value_enc=r.v FROM rekey_values AS r WHERE r.p='variable.value_enc' AND r.id=t.id;
UPDATE channel AS t SET config_enc=r.v FROM rekey_values AS r WHERE r.p='channel.config_enc' AND r.id=t.id;
UPDATE ansible_project AS t SET git_key_enc=r.v FROM rekey_values AS r WHERE r.p='ansible_project.git_key_enc' AND r.id=t.id;
UPDATE ansible_project AS t SET vault_password_enc=r.v FROM rekey_values AS r WHERE r.p='ansible_project.vault_password_enc' AND r.id=t.id;
UPDATE meta AS t SET value=r.v FROM rekey_values AS r WHERE r.p='meta.recovery_hmac' AND r.id=0 AND t.key='recovery_hmac';
UPDATE setting AS t SET value=json_set(value,'$.client_secret_enc',r.v) FROM rekey_values AS r WHERE r.p='oidc.client_secret_enc' AND r.id=0 AND t.key='oidc';
DROP TABLE rekey_values;`
