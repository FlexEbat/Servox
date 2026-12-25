package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	if rotate {
		return managedOpen(context.Background(), dir, openRekey, nil)
	}
	return managedOpen(context.Background(), dir, openServing, nil)
}

// Only service startup supplies an existing master key for a protected upgrade.
func OpenForServe(ctx context.Context, dir string, key KeyCheck) (*Store, error) {
	return managedOpen(ctx, dir, openServing, key)
}

// Compatibility: create a fresh installation for local admin create, or open
// either supported initialized version without upgrading its schema.
func OpenForAdmin(dir string) (*Store, error) {
	return managedOpen(context.Background(), dir, openAdmin, nil)
}

// Owner policy changes must target a previously initialized installation.
func OpenExisting(dir string) (*Store, error) {
	return managedOpen(context.Background(), dir, openExisting, nil)
}

func managedOpen(ctx context.Context, dir string, intent openIntent, key KeyCheck) (*Store, error) {
	abs, e := filepath.Abs(dir)
	if e != nil {
		return nil, e
	}
	if intent == openServing || intent == openAdmin {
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
	lock := unix.LOCK_SH
	if intent == openRekey {
		lock = unix.LOCK_EX
	}
	anchor, e := s.lockDirectory(lock, "data directory in use; stop Servox before offline storage maintenance")
	if e != nil {
		return failed(e)
	}
	if e = s.openDatabases(ctx, anchor, intent, key); e != nil {
		return failed(e)
	}
	return s, nil
}

// The held directory must be private and still named both before and after
// changing its lock. No database or backup is opened before this succeeds.
func (s *Store) lockDirectory(mode int, message string) (string, error) {
	if _, e := s.checkedDir(); e != nil {
		return "", e
	}
	if e := unix.Flock(int(s.guard.Fd()), mode|unix.LOCK_NB); e != nil {
		return "", errors.New(message)
	} // #nosec G115 -- Linux file descriptors fit in int.
	return s.checkedDir()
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
const sealedRowsV1 = `SELECT 'user.totp_secret_enc' AS purpose,id,totp_secret_enc AS val FROM user WHERE totp_secret_enc<>''
 UNION ALL SELECT 'server_credential.private_key_enc',server_id,private_key_enc FROM server_credential WHERE private_key_enc<>''
 UNION ALL SELECT 'variable.value_enc',id,value_enc FROM variable WHERE value_enc<>''
 UNION ALL SELECT 'channel.config_enc',id,config_enc FROM channel WHERE config_enc<>''
 UNION ALL SELECT 'ansible_project.git_key_enc',id,git_key_enc FROM ansible_project WHERE git_key_enc<>''
 UNION ALL SELECT 'ansible_project.vault_password_enc',id,vault_password_enc FROM ansible_project WHERE vault_password_enc<>''
 UNION ALL SELECT 'oidc.client_secret_enc',0,json_extract(s.value,'$.client_secret_enc') FROM setting AS s WHERE s.key='oidc' AND (` + knownOIDCRoot + `) AND json_type(s.value,'$.client_secret_enc')='text' AND json_extract(s.value,'$.client_secret_enc')<>''
 UNION ALL SELECT 'meta.recovery_hmac',0,value FROM meta WHERE key='recovery_hmac'`

const sealedRowsV2 = sealedRowsV1 + ` UNION ALL SELECT 'server_credential_candidate.private_key_enc',server_id,private_key_enc FROM server_credential_candidate`

const protectedSuffix = ` OR EXISTS(` + opaqueOIDC + `) OR EXISTS(SELECT 1 FROM user WHERE password_hash<>'') OR EXISTS(SELECT 1 FROM session) OR EXISTS(SELECT 1 FROM api_token) OR EXISTS(SELECT 1 FROM recovery_code) OR EXISTS(SELECT 1 FROM meta WHERE (key IN ('setup_active','setup_spent') OR key GLOB 'pre:*') AND value<>'')`
const protectedV1 = `SELECT EXISTS(SELECT 1 FROM (` + sealedRowsV1 + `))` + protectedSuffix
const protectedV2 = `SELECT EXISTS(SELECT 1 FROM (` + sealedRowsV2 + `))` + protectedSuffix

func protectedRows(ctx context.Context, q migrationReader, version int) (bool, error) {
	var existing bool
	var e error
	if version == mainSchemaVersion {
		e = q.QueryRowContext(ctx, protectedV2).Scan(&existing)
	} else {
		e = q.QueryRowContext(ctx, protectedV1).Scan(&existing)
	}
	return existing, e
}

func (s *Store) sealedRowsSQL() string {
	if s.mainVersion == mainSchemaVersion {
		return sealedRowsV2
	}
	return sealedRowsV1
}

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
		existing, e := protectedRows(ctx, tx.db, s.mainVersion)
		if e != nil {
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
	path, staging string
	identity      os.FileInfo
}

type snapshotVerifier func(context.Context, string, bool) error

// SQLite names its WAL, shared memory and rollback journal next to the file.
// A companion left by an unrelated database can replay stale pages over a new
// basename. Lstat also refuses dangling symlinks and non-regular entries.
func absentSnapshotPath(path string) error {
	if _, e := os.Lstat(path); e == nil {
		return fmt.Errorf("recovery entry %q already exists: %w", filepath.Base(path), os.ErrExist)
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	return nil
}
func absentSnapshotCompanions(path string) error {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if e := absentSnapshotPath(path + suffix); e != nil {
			return e
		}
	}
	return nil
}
func absentSnapshotFamily(path string) error {
	if e := absentSnapshotPath(path); e != nil {
		return e
	}
	return absentSnapshotCompanions(path)
}
func ownedFilePath(path string, identity os.FileInfo) error {
	current, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if identity == nil || !current.Mode().IsRegular() || current.Mode().Perm() != 0600 || !os.SameFile(identity, current) {
		return errors.New("recovery file identity or private mode changed")
	}
	return nil
}
func ownedSnapshotPath(path string, identity os.FileInfo) error {
	if e := ownedFilePath(path, identity); e != nil {
		return e
	}
	return absentSnapshotCompanions(path)
}
func (b ownedSnapshot) validate() error {
	if e := ownedSnapshotPath(b.path, b.identity); e != nil {
		return e
	}
	return ownedSnapshotPath(b.staging, b.identity)
}

// Prefer the verified private staging alias if the published name is no
// longer ours or has acquired a companion. Never claim an unrelated inode.
func (b ownedSnapshot) receipt() string {
	if ownedSnapshotPath(b.path, b.identity) == nil {
		return b.path
	}
	if b.staging != "" && ownedSnapshotPath(b.staging, b.identity) == nil {
		return b.staging
	}
	return b.path
}
func removeOwnedSnapshot(path string, identity os.FileInfo) error {
	if e := ownedSnapshotPath(path, identity); e != nil {
		return e
	}
	return os.Remove(path)
}

// Keep the verified second link until the transaction has committed and the
// published identity was rechecked. An ambiguous outcome retains it.
func (b ownedSnapshot) finalize() error {
	if e := b.validate(); e != nil {
		return e
	}
	return errors.Join(removeOwnedSnapshot(b.staging, b.identity), syncDirectory(filepath.Dir(b.path)), ownedSnapshotPath(b.path, b.identity))
}

func recoveryPath(dir, generation string) string {
	id := sha256.Sum256([]byte(generation))
	return filepath.Join(dir, "main-before-rekey-"+hex.EncodeToString(id[:])+".db")
}
func backupMain(ctx context.Context, dir, generation string) (ownedSnapshot, error) {
	return backupAt(ctx, dir, recoveryPath(dir, generation), verifySnapshotMode)
}

func backupAt(ctx context.Context, dir, dest string, verify snapshotVerifier) (snapshot ownedSnapshot, err error) {
	// Refuse the entire SQLite file family before consuming additional space;
	// check it again immediately before the atomic no-replace publication.
	if e := absentSnapshotFamily(dest); e != nil {
		if errors.Is(e, os.ErrExist) {
			return ownedSnapshot{path: dest}, e
		}
		return ownedSnapshot{}, e
	}
	f, e := os.CreateTemp(dir, ".servox-backup-*.tmp")
	if e != nil {
		return ownedSnapshot{}, e
	}
	defer func() {
		// If publication acquired a verified inode, keep this private alias
		// until the transaction outcome is known. Otherwise only unlink the
		// still-owned scratch inode, never a foreign name or companion.
		if snapshot.staging == "" {
			if info, e := f.Stat(); e == nil {
				_ = removeOwnedSnapshot(f.Name(), info)
			}
		}
		_ = f.Close()
	}()
	target := (&url.URL{Scheme: "file", Path: f.Name()}).String()
	if e = copyIsolatedSnapshot(ctx, dir, f.Name(), target); e != nil {
		return ownedSnapshot{}, e
	}
	return publishSnapshotAt(ctx, dir, f, target, dest, verify)
}

func copyIsolatedSnapshot(ctx context.Context, dir, path, uri string) error {
	if e := absentSnapshotCompanions(path); e != nil {
		return e
	}
	return copyOnline(ctx, dir, uri)
}

func copyOnline(ctx context.Context, dir, target string) error {
	name := filepath.Join(dir, "main.db")
	info, e := regularDatabase(name)
	if e != nil {
		return e
	}
	if info == nil {
		return errors.New("backup source is missing")
	}
	source, e := connectFile(name)
	if e != nil {
		return e // servox-cov:uncovered: SQLite driver registration and the URL encoder are fixed; the subsequent connection acquisition detects source open errors.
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
	return publishSnapshotAt(ctx, dir, f, target, recoveryPath(dir, generation), verifySnapshotMode)
}

func publishSnapshotAt(ctx context.Context, dir string, f *os.File, target, finished string, verify snapshotVerifier) (ownedSnapshot, error) {
	if e := absentSnapshotCompanions(f.Name()); e != nil {
		return ownedSnapshot{}, e
	}
	if e := verify(ctx, target, false); e != nil {
		return ownedSnapshot{}, e
	}
	info, statErr := f.Stat()
	if e := errors.Join(statErr, f.Chmod(0600), f.Sync()); e != nil {
		return ownedSnapshot{}, e
	}
	if e := ownedSnapshotPath(f.Name(), info); e != nil {
		return ownedSnapshot{}, e
	}
	// The verified private alias must itself be durable before publishing
	// a name another unsupported process could subsequently replace.
	if e := syncDirectory(dir); e != nil {
		return ownedSnapshot{}, e
	}
	if e := absentSnapshotFamily(finished); e != nil {
		if errors.Is(e, os.ErrExist) {
			return ownedSnapshot{path: finished}, e
		}
		return ownedSnapshot{}, e
	}
	published, e := linkSnapshot(f.Name(), finished, info)
	if e != nil {
		return published, e
	}
	// Verify the exact named recovery inode, ignoring sidecar replay and
	// never opening a foreign companion for write. The full CHECK/integrity
	// validation was already performed on the same inode while private.
	namedURI := (&url.URL{Scheme: "file", Path: finished}).String()
	if e := verify(ctx, namedURI, true); e != nil {
		return published, e
	}
	if e := published.validate(); e != nil {
		return published, e
	}
	return published, syncDirectory(dir)
}

// Keep the kernel's no-replace check even after the filename-family
// preflight, and immediately revalidate the resulting two owned links.
func linkSnapshot(staging, finished string, info os.FileInfo) (ownedSnapshot, error) {
	if e := os.Link(staging, finished); e != nil {
		if errors.Is(e, os.ErrExist) {
			return ownedSnapshot{path: finished}, e
		}
		return ownedSnapshot{}, e
	}
	published := ownedSnapshot{path: finished, staging: staging, identity: info}
	return published, published.validate()
}

// Only a confirmed database rollback permits removing a snapshot produced by
// this call. Preserve both the valid alias and any foreign files if identity
// or companion state changed; do not silently delete a recovery candidate.
func (b ownedSnapshot) discard() bool {
	if b.validate() != nil {
		return false
	}
	return removeOwnedSnapshot(b.path, b.identity) == nil && removeOwnedSnapshot(b.staging, b.identity) == nil && syncDirectory(filepath.Dir(b.path)) == nil
}
func syncDirectory(path string) error {
	d, e := os.OpenFile(path+"/.", os.O_RDONLY|unix.O_DIRECTORY, 0) // #nosec G304 -- Production passes the held directory descriptor via procfs.
	if e != nil {
		return e
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
func snapshotDSN(uri string, immutable bool) string {
	if immutable {
		return uri + "?mode=ro&immutable=1"
	}
	return uri + "?mode=rw"
}
func verifySnapshot(ctx context.Context, uri string) error {
	return verifySnapshotMode(ctx, uri, false)
}
func verifySnapshotMode(ctx context.Context, uri string, immutable bool) error {
	// SQLite can skip CHECK constraint verification on a read-only connection.
	// Verify the private temporary inode in mode=rw (never creates a missing
	// file), and the published name in immutable mode (never replays journals).
	check, e := sql.Open("sqlite", snapshotDSN(uri, immutable))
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
		changes, e := rotations(ctx, tx.db, s.sealedRowsSQL(), wrap)
		if e != nil {
			return e
		}
		// Only primitives are marshalled; the JSON contains no decrypted secrets.
		payload, _ := json.Marshal(changes)
		if _, e = tx.db.ExecContext(ctx, `CREATE TEMP TABLE rekey_values AS SELECT json_extract(value,'$.P') AS p,json_extract(value,'$.ID') AS id,json_extract(value,'$.V') AS v FROM json_each(?)`, string(payload)); e != nil {
			return e
		}
		if _, e = tx.db.ExecContext(ctx, s.applyRekeySQL()); e != nil {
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
		if _, e = tx.db.ExecContext(ctx, writeCheck, check); e != nil {
			return e
		}
		return backup.validate()
	})
	if e == nil && backup.path != "" {
		if _, e = s.checkedDir(); e == nil {
			e = backup.finalize()
		}
		if e != nil {
			e = fmt.Errorf("rekey committed; recovery location requires inspection: %w", e)
		}
	}
	if backup.path == "" || rolledBack && backup.discard() {
		return "", e
	}
	return filepath.Join(s.dir, filepath.Base(backup.receipt())), e
}
func rotations(ctx context.Context, tx *sql.Tx, query string, wrap Rewrap) ([]replacement, error) {
	rows, e := tx.QueryContext(ctx, query)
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

const rekeyUpdates = `UPDATE user AS t SET totp_secret_enc=r.v FROM rekey_values AS r WHERE r.p='user.totp_secret_enc' AND r.id=t.id;
UPDATE server_credential AS t SET private_key_enc=r.v FROM rekey_values AS r WHERE r.p='server_credential.private_key_enc' AND r.id=t.server_id;
UPDATE variable AS t SET value_enc=r.v FROM rekey_values AS r WHERE r.p='variable.value_enc' AND r.id=t.id;
UPDATE channel AS t SET config_enc=r.v FROM rekey_values AS r WHERE r.p='channel.config_enc' AND r.id=t.id;
UPDATE ansible_project AS t SET git_key_enc=r.v FROM rekey_values AS r WHERE r.p='ansible_project.git_key_enc' AND r.id=t.id;
UPDATE ansible_project AS t SET vault_password_enc=r.v FROM rekey_values AS r WHERE r.p='ansible_project.vault_password_enc' AND r.id=t.id;
UPDATE meta AS t SET value=r.v FROM rekey_values AS r WHERE r.p='meta.recovery_hmac' AND r.id=0 AND t.key='recovery_hmac';
UPDATE setting AS t SET value=json_set(value,'$.client_secret_enc',r.v) FROM rekey_values AS r WHERE r.p='oidc.client_secret_enc' AND r.id=0 AND t.key='oidc';
`

const applyRekeyV1 = rekeyUpdates + "DROP TABLE rekey_values;"
const applyRekeyV2 = rekeyUpdates + `UPDATE server_credential_candidate AS t SET private_key_enc=r.v FROM rekey_values AS r WHERE r.p='server_credential_candidate.private_key_enc' AND r.id=t.server_id;
DROP TABLE rekey_values;`

func (s *Store) applyRekeySQL() string {
	if s.mainVersion == mainSchemaVersion {
		return applyRekeyV2
	}
	return applyRekeyV1
}
