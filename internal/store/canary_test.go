package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"servox/internal/secrets"
)

func fixtureKey(t *testing.T) secrets.Secret {
	t.Helper()
	var b [32]byte
	_, _ = rand.Read(b[:])
	k := secrets.New(b[:])
	clear(b[:])
	t.Cleanup(k.Wipe)
	return k
}

func fixtureInsert(name string) string {
	switch name {
	case "user":
		return "INSERT INTO user(id,username,display_name,email,role,auth_source,password_hash,must_change_password,totp_secret_enc,totp_enabled,totp_last_step,oidc_issuer,oidc_subject,locale,theme,timezone,disabled,failed_logins,lock_level,locked_until,password_changed_at,last_login_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
	case "server":
		return "INSERT INTO server(id,name,host,port,group_id,country,description,status,last_error,privilege_mode,jump_server_id,host_key_type,host_key_fingerprint,host_key_pinned_at,os_id,os_version,kernel,arch,exporter_state,exporter_version,terminal_enabled,maintenance_until,last_seen_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
	case "server_credential":
		return "INSERT INTO server_credential(server_id,public_key,private_key_enc,created_at,rotate_after,prev_public_key) VALUES(?,?,?,?,?,?)"
	case "server_credential_candidate":
		return "INSERT INTO server_credential_candidate(server_id,public_key,private_key_enc,created_at,base_fingerprint,base_created_at,binding,proof_outcome,proof_checked_at,proof_binding,proof_revision) VALUES(?,?,?,?,?,?,?,?,?,?,?)"
	case "variable":
		return "INSERT INTO variable(id,name,scope_type,scope_id,value_enc,is_secret,updated_by,updated_at) VALUES(?,?,?,?,?,?,?,?)"
	case "channel":
		return "INSERT INTO channel(id,name,kind,config_enc,locale,enabled,quiet_hours,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)"
	case "ansible_project":
		return "INSERT INTO ansible_project(id,name,source,git_url,git_ref,git_key_enc,git_host_fingerprint,vault_password_enc,synced_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)"
	default:
		panic("unknown schema fixture: " + name)
	}
}
func fixtureSelect(name string) string {
	switch name {
	case "user.totp_secret_enc":
		return "SELECT totp_secret_enc FROM user"
	case "server_credential.private_key_enc":
		return "SELECT private_key_enc FROM server_credential"
	case "server_credential_candidate.private_key_enc":
		return "SELECT private_key_enc FROM server_credential_candidate"
	case "variable.value_enc":
		return "SELECT value_enc FROM variable"
	case "channel.config_enc":
		return "SELECT config_enc FROM channel"
	case "ansible_project.git_key_enc":
		return "SELECT git_key_enc FROM ansible_project"
	case "ansible_project.vault_password_enc":
		return "SELECT vault_password_enc FROM ansible_project"
	default:
		panic("unknown schema fixture: " + name)
	}
}

func secureRow(t *testing.T, s *Store, table string, override map[string]any) {
	t.Helper()
	rows, e := s.main.Query("SELECT name,type,\"notnull\",pk FROM pragma_table_info(?) ORDER BY cid", table)
	if e != nil {
		t.Fatal(e)
	}
	var values []any
	for rows.Next() {
		var name, kind string
		var required, pk int
		if e := rows.Scan(&name, &kind, &required, &pk); e != nil {
			t.Fatal(e)
		}
		v, ok := override[name]
		if !ok {
			switch {
			case pk != 0:
				v = int64(1)
			case required == 0:
				v = nil
			case kind == "INTEGER":
				v = int64(0)
			default:
				v = ""
			}
		}
		values = append(values, v)
	}
	if e := errors.Join(rows.Err(), rows.Close()); e != nil {
		t.Fatal(e)
	}
	_, e = s.main.Exec(fixtureInsert(table), values...)
	if e != nil {
		t.Fatal(table, e)
	}
}
func TestS1_5MasterKeyCheck(t *testing.T) {
	d := privateStoreDir(t)
	s, e := Open(d)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = s.Close() }()
	a, b := fixtureKey(t), fixtureKey(t)
	if e = s.CheckKey(t.Context(), a); e != nil {
		t.Fatal(e)
	}
	var stored string
	if e = s.main.QueryRow("SELECT value FROM meta WHERE key='master_key_check'").Scan(&stored); e != nil || !strings.HasPrefix(stored, "v1:") {
		t.Fatal("missing encrypted marker")
	}
	if e = s.CheckKey(t.Context(), b); !errors.Is(e, ErrWrongKey) {
		t.Fatal("wrong key did not stop startup")
	}
	if e = s.CheckKey(t.Context(), a); e != nil {
		t.Fatal(e)
	}
	if _, e = s.main.Exec("UPDATE meta SET value='v2:unknown' WHERE key='master_key_check'"); e != nil {
		t.Fatal(e)
	}
	if e = s.CheckKey(t.Context(), a); !errors.Is(e, ErrWrongKey) {
		t.Fatal("invalid marker replaced")
	}
	if _, e = s.main.Exec("DELETE FROM meta WHERE key='master_key_check'"); e != nil {
		t.Fatal(e)
	}
	secureRow(t, s, "variable", map[string]any{"name": "existing", "scope_type": "global", "value_enc": stored})
	if e = s.CheckKey(t.Context(), b); !errors.Is(e, ErrWrongKey) {
		t.Fatal("missing marker adopted over an existing secret")
	}
}
func TestS1_6RotateAllColumnsWithAtomicRollback(t *testing.T) {
	dir := privateStoreDir(t)
	s, e := Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = s.Close() }()
	a, b, c := fixtureKey(t), fixtureKey(t), fixtureKey(t)
	if e = s.CheckKey(t.Context(), a); e != nil {
		t.Fatal(e)
	}
	plain := secrets.New([]byte("disposable rotation fixture"))
	defer plain.Wipe()
	purposes := []string{"user.totp_secret_enc", "server_credential.private_key_enc", "variable.value_enc", "channel.config_enc", "ansible_project.git_key_enc", "ansible_project.vault_password_enc", "server_credential_candidate.private_key_enc"}
	candidateSeed := secrets.New(make([]byte, 32))
	defer candidateSeed.Wipe()
	sealed := map[string]string{}
	for _, p := range purposes {
		value := plain
		if p == "server_credential_candidate.private_key_enc" {
			value = candidateSeed
		}
		out, e := secrets.Seal(a, p, 1, value)
		if e != nil {
			t.Fatal(e)
		}
		sealed[p] = out
	}
	secureRow(t, s, "user", map[string]any{"username": "fixture", "role": "admin", "auth_source": "local", "locale": "en", "theme": "system", "totp_secret_enc": sealed[purposes[0]]})
	secureRow(t, s, "server", map[string]any{"name": "fixture", "host": "localhost", "port": 22, "status": "unknown", "privilege_mode": "none", "exporter_state": "none"})
	secureRow(t, s, "server_credential", map[string]any{"server_id": 1, "private_key_enc": sealed[purposes[1]]})
	secureRow(t, s, "variable", map[string]any{"scope_type": "global", "value_enc": sealed[purposes[2]]})
	secureRow(t, s, "channel", map[string]any{"kind": "email", "locale": "en", "config_enc": sealed[purposes[3]]})
	secureRow(t, s, "ansible_project", map[string]any{"source": "inline", "git_key_enc": sealed[purposes[4]], "vault_password_enc": sealed[purposes[5]]})
	private := ed25519.NewKeyFromSeed(candidateSeed.Reveal())
	defer clear(private)
	public := serviceKeyPrefix + base64.StdEncoding.EncodeToString(append([]byte(ed25519WirePrefix), private[ed25519.SeedSize:]...))
	at := stamp(time.Unix(100, 0))
	secureRow(t, s, "server_credential_candidate", map[string]any{"server_id": 1, "private_key_enc": sealed[purposes[6]], "public_key": public, "created_at": at, "base_created_at": at, "base_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "binding": strings.Repeat("a", 64)})

	var inventory []string
	rows, e := s.main.Query("SELECT s.name||'.'||p.name FROM sqlite_schema s,pragma_table_info(s.name) p WHERE s.type='table' AND p.name GLOB '*_enc' ORDER BY 1")
	if e != nil {
		t.Fatal(e)
	}
	for rows.Next() {
		var p string
		if e := rows.Scan(&p); e != nil {
			t.Fatal(e)
		}
		inventory = append(inventory, p)
	}
	if e := errors.Join(rows.Err(), rows.Close()); e != nil {
		t.Fatal(e)
	}
	if len(inventory) != len(purposes) {
		t.Fatal("rotation fixture must cover every encrypted schema field", inventory)
	}
	wrap := func(p string, id int64, enc string) (string, error) { return secrets.Rewrap(a, b, p, id, enc) }
	checkValues := func(db *sql.DB, k secrets.Secret, same bool) {
		t.Helper()
		for _, p := range inventory {
			var v string
			if e := db.QueryRow(fixtureSelect(p)).Scan(&v); e != nil {
				t.Fatal(e)
			}
			x, e := secrets.Open(k, p, 1, v)
			want := plain
			if p == "server_credential_candidate.private_key_enc" {
				want = candidateSeed
			}
			if e != nil || !bytes.Equal(want.Reveal(), x.Reveal()) || (v == sealed[p]) != same {
				t.Fatal("incorrect value for " + p)
			}
			x.Wipe()
		}
	}
	if _, e = s.Rekey(t.Context(), c, b, wrap); !errors.Is(e, ErrWrongKey) {
		t.Fatal("unknown old key permitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	_, e = s.Rekey(ctx, a, b, func(p string, id int64, v string) (string, error) {
		calls++
		if calls == 3 {
			cancel()
			return "", context.Canceled
		}
		return wrap(p, id, v)
	})
	if e == nil || calls != 3 {
		t.Fatal("cancellation did not interrupt")
	}
	checkValues(s.main, a, true)
	if e = s.CheckKey(t.Context(), a); e != nil {
		t.Fatal(e)
	}
	// These faults occur after every set-based UPDATE, before the final key
	// check is stored. The rollback must restore the actual row values as well.
	for _, keys := range [][2]KeyCheck{{failNewReference{a}, b}, {a, failNewReference{b}}} {
		if _, e := s.Rekey(t.Context(), keys[0], keys[1], wrap); e == nil {
			t.Fatal("failed finalization reported success")
		}
		checkValues(s.main, a, true)
		if e = s.CheckKey(t.Context(), a); e != nil {
			t.Fatal("old key lost after rollback")
		}
	}
	backup, e := s.Rekey(t.Context(), a, b, wrap)
	if e != nil {
		t.Fatal(e)
	}
	checkValues(s.main, b, false)
	if e = s.CheckKey(t.Context(), a); !errors.Is(e, ErrWrongKey) {
		t.Fatal("old key still accepted")
	}
	if e = s.CheckKey(t.Context(), b); e != nil {
		t.Fatal(e)
	}
	info, e := os.Stat(backup)
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("backup missing or permissive")
	}
	bak, e := sql.Open("sqlite", backup)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = bak.Close() }()
	checkValues(bak, a, true)
	t.Run("BUG-16 reject an unrelated old key even when the new key is already active", func(t *testing.T) {
		if _, e := s.Rekey(t.Context(), c, b, wrap); !errors.Is(e, ErrWrongKey) {
			t.Fatal("unrelated old key was accepted as an idempotent retry")
		}
	})
	copy, e := s.Rekey(t.Context(), a, b, wrap)
	if e != nil || copy != "" {
		t.Fatal("repeat was not a no-op")
	}
	if path, e := s.Rekey(t.Context(), b, b, wrap); e != nil || path != "" {
		t.Fatal("already-current pair not idempotent")
	}
	if _, e := s.Rekey(t.Context(), b, c, func(p string, id int64, val string) (string, error) { return secrets.Rewrap(b, c, p, id, val) }); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Rekey(t.Context(), a, c, wrap); !errors.Is(e, ErrWrongKey) {
		t.Fatal("superseded predecessor was accepted")
	}

}
func TestS1_6RepeatedRotationFailure(t *testing.T) {
	t.Run("BUG-19 confirmed rollbacks do not accumulate backups and a later retry succeeds", func(t *testing.T) {
		s := newStore(t)
		a, b := fixtureKey(t), fixtureKey(t)
		if e := s.CheckKey(t.Context(), a); e != nil {
			t.Fatal(e)
		}
		val := secrets.New([]byte("synthetic-retry-value"))
		defer val.Wipe()
		enc, e := secrets.Seal(a, "variable.value_enc", 1, val)
		if e != nil {
			t.Fatal(e)
		}
		secureRow(t, s, "variable", map[string]any{"scope_type": "global", "value_enc": enc})
		var marker string
		if e = s.main.QueryRow(readCheck).Scan(&marker); e != nil {
			t.Fatal(e)
		}
		if _, e = s.main.Exec("CREATE TRIGGER forbid_final_marker BEFORE UPDATE ON meta WHEN NEW.value <> OLD.value BEGIN SELECT RAISE(ABORT,'fixture refusal'); END"); e != nil {
			t.Fatal(e)
		}
		wrap := func(p string, id int64, v string) (string, error) { return secrets.Rewrap(a, b, p, id, v) }
		// An unrelated operator backup is never a candidate for cleanup.
		preserve := filepath.Join(s.dir, "main-before-rekey-operator.db")
		if e = os.WriteFile(preserve, []byte("not part of this rotation"), 0600); e != nil {
			t.Fatal(e)
		}
		for range 2 {
			backup, e := s.Rekey(t.Context(), a, b, wrap)
			if e == nil || backup != "" {
				t.Fatal("confirmed rollback retained or advertised an extra snapshot")
			}
			files, e := filepath.Glob(filepath.Join(s.dir, "main-before-rekey-*.db"))
			if e != nil || len(files) != 1 || files[0] != preserve {
				t.Fatal("snapshots accumulated or an unrelated backup was touched")
			}
			var stored, active, integrity string
			if e = s.main.QueryRow("SELECT value_enc FROM variable").Scan(&stored); e != nil || stored != enc {
				t.Fatal("ciphertext changed")
			}
			if e = s.main.QueryRow(readCheck).Scan(&active); e != nil || active != marker || s.CheckKey(t.Context(), a) != nil || !errors.Is(s.CheckKey(t.Context(), b), ErrWrongKey) {
				t.Fatal("old key or marker changed")
			}
			if e = s.main.QueryRow("PRAGMA integrity_check").Scan(&integrity); e != nil || integrity != "ok" {
				t.Fatal("database integrity")
			}
		}
		if _, e = s.main.Exec("DROP TRIGGER forbid_final_marker"); e != nil {
			t.Fatal(e)
		}
		backup, e := s.Rekey(t.Context(), a, b, wrap)
		if e != nil || backup == "" || s.CheckKey(t.Context(), b) != nil {
			t.Fatal("retry after removing the failure did not rotate")
		}
		keep, e := os.ReadFile(preserve) // #nosec G304 -- Explicit unrelated file inside this test-owned temporary directory.
		if e != nil || string(keep) != "not part of this rotation" {
			t.Fatal("unrelated file changed")
		}
	})
}

func TestS1_9CanaryInMainAndWAL(t *testing.T) {
	t.Run("BUG-21 production rotation writes protected data to the real WAL and database", func(t *testing.T) {
		d := privateStoreDir(t)
		s, e := Open(d)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = s.Close() }()
		k := fixtureKey(t)
		if e = s.CheckKey(t.Context(), k); e != nil {
			t.Fatal(e)
		}
		var nonce [20]byte
		_, _ = rand.Read(nonce[:])
		canary := []byte(fmt.Sprintf("synthetic-canary-%x", nonce[:]))
		secret := secrets.New(canary)
		defer secret.Wipe()
		ciphertext, e := secrets.Seal(k, "variable.value_enc", 1, secret)
		if e != nil {
			t.Fatal(e)
		}
		secureRow(t, s, "variable", map[string]any{"scope_type": "global", "value_enc": ciphertext})
		next := fixtureKey(t)
		backup, e := s.Rekey(t.Context(), k, next, func(p string, id int64, val string) (string, error) { return secrets.Rewrap(k, next, p, id, val) })
		if e != nil || backup == "" {
			t.Fatal("production rotation failed", e)
		}
		var saved string
		if e = s.main.QueryRow("SELECT value_enc FROM variable WHERE id=1").Scan(&saved); e != nil || saved == ciphertext {
			t.Fatal("production rotation did not update stored ciphertext")
		}
		after, e := secrets.Open(next, "variable.value_enc", 1, saved)
		if e != nil || !bytes.Equal(after.Reveal(), canary) {
			t.Fatal("production write did not preserve the synthetic value")
		}
		after.Wipe()
		for _, checkpoint := range []bool{false, true} {
			if checkpoint {
				var busy, frames, applied int
				if e = s.main.QueryRow("PRAGMA wal_checkpoint(PASSIVE)").Scan(&busy, &frames, &applied); e != nil || busy != 0 || frames <= 0 || applied != frames {
					t.Fatal("WAL was not fully checkpointed", e)
				}
			}
			for _, name := range []string{"main.db", "main.db-wal"} {
				data, e := os.ReadFile(filepath.Join(d, name)) // #nosec G304 -- Reads only the explicit file in this test-owned temporary directory.
				if e != nil || len(data) == 0 {
					t.Fatal("missing actual database/WAL")
				}
				if bytes.Contains(data, canary) || bytes.Contains(data, k.Reveal()) || bytes.Contains(data, next.Reveal()) {
					t.Fatal("plaintext in " + name)
				}
			}
		}
	})
}

type failNewReference struct{ secrets.Secret }

func (f failNewReference) NewCheck(string) (string, error) {
	return "", errors.New("cannot create test reference")
}

type unavailableCheck struct{}

func (unavailableCheck) NewCheck(string) (string, error) {
	return "", errors.New("synthetic certificate storage failure")
}
func (unavailableCheck) ReadCheck(string) (string, bool) { return "", false }
func TestS1_5MissingAndIncompleteStorage(t *testing.T) {
	for _, ddl := range []string{"DROP TABLE meta", "DROP TABLE variable"} {
		s := newStore(t)
		if _, e := s.main.Exec(ddl); e != nil {
			t.Fatal(e)
		}
		if e := s.CheckKey(t.Context(), fixtureKey(t)); e == nil {
			t.Fatal("unreadable schema adopted")
		}
	}
	s := newStore(t)
	if e := s.CheckKey(t.Context(), unavailableCheck{}); e == nil {
		t.Fatal("missing initial check accepted")
	}
	var n int
	if e := s.main.QueryRow("SELECT count(*) FROM meta WHERE key='master_key_check'").Scan(&n); e != nil || n != 0 {
		t.Fatal("failed initialization left a check")
	}
}
func TestS1_6GuardedPrivateDataDirectory(t *testing.T) {
	t.Run("BUG-22 shared or replaced storage is rejected without modifying it", func(t *testing.T) {
		base := t.TempDir()
		public := filepath.Join(base, "shared")
		if e := os.Mkdir(public, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.Chmod(public, 0755); e != nil {
			t.Fatal(e)
		} // #nosec G302 -- Deliberately non-private, disposable test fixture.
		if got, e := ManagedOpen(public, false); e == nil {
			_ = got.Close()
			t.Fatal("shared directory accepted")
		}
		info, e := os.Stat(public)
		if e != nil || info.Mode().Perm() != 0755 {
			t.Fatal("changed operator directory permissions")
		}
		list, e := os.ReadDir(public)
		if e != nil || len(list) != 0 {
			t.Fatal("created files in rejected directory")
		}
		priv, park := filepath.Join(base, "private"), filepath.Join(base, "parked")
		s, e := ManagedOpen(priv, false)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = s.Close() }()
		a, b := fixtureKey(t), fixtureKey(t)
		if e = s.CheckKey(t.Context(), a); e != nil {
			t.Fatal(e)
		}
		info, e = os.Stat(priv)
		if e != nil || !privateDir(info, os.Geteuid()) || privateDir(info, os.Geteuid()^1) {
			t.Fatal("directory must belong to the service UID")
		}
		if e = os.Rename(priv, park); e != nil {
			t.Fatal(e)
		}
		if e = os.Mkdir(priv, 0700); e != nil {
			t.Fatal(e)
		}
		if e = s.CheckKey(t.Context(), a); e == nil {
			t.Fatal("key check accepted a replacement path")
		}
		if out, e := s.Rekey(t.Context(), a, b, func(p string, i int64, v string) (string, error) { return secrets.Rewrap(a, b, p, i, v) }); e == nil || out != "" {
			t.Fatal("rotated after replacement of the locked data directory")
		}
		list, e = os.ReadDir(priv)
		if e != nil || len(list) != 0 {
			t.Fatal("replacement directory was touched")
		}
		if e = os.Remove(priv); e != nil {
			t.Fatal(e)
		}
		if e = os.Rename(park, priv); e != nil {
			t.Fatal(e)
		}
		if e = s.CheckKey(t.Context(), a); e != nil {
			t.Fatal("original key no longer valid")
		}
	})
}
func TestS1_6RetainedRecoverySnapshot(t *testing.T) {
	t.Run("BUG-19 uncertain commit preserves one verified old-key snapshot across retries", func(t *testing.T) {
		dir := privateStoreDir(t)
		a, b := fixtureKey(t), fixtureKey(t)
		setup, e := Open(dir)
		if e != nil {
			t.Fatal(e)
		}
		if e = setup.CheckKey(t.Context(), a); e != nil {
			t.Fatal(e)
		}
		if _, e = setup.main.Exec("CREATE TABLE rekey_parent(id INTEGER PRIMARY KEY); CREATE TABLE rekey_child(id INTEGER REFERENCES rekey_parent(id) DEFERRABLE INITIALLY DEFERRED); CREATE TRIGGER fail_commit AFTER UPDATE ON meta WHEN NEW.value<>OLD.value BEGIN INSERT INTO rekey_child VALUES(42); END"); e != nil {
			t.Fatal(e)
		}
		if e = setup.Close(); e != nil {
			t.Fatal(e)
		}
		var retained string
		var identity os.FileInfo
		for i := range 2 {
			s, e := ManagedOpen(dir, true)
			if e != nil {
				t.Fatal(e)
			}
			out, err := s.Rekey(t.Context(), a, b, func(p string, id int64, val string) (string, error) { return secrets.Rewrap(a, b, p, id, val) })
			if e = s.Close(); e != nil {
				t.Fatal(e)
			}
			if err == nil || out == "" {
				t.Fatal("unconfirmed transaction or existing recovery file not reported")
			}
			current, e := os.Stat(out)
			if e != nil {
				t.Fatal(e)
			}
			if i == 0 {
				retained = out
				identity = current
			} else if out != retained || !os.SameFile(current, identity) {
				t.Fatal("replaced existing recovery snapshot")
			}
			found, e := filepath.Glob(filepath.Join(dir, "main-before-rekey-*.db"))
			if e != nil || len(found) != 1 {
				t.Fatal("ambiguous retry accumulated snapshots")
			}
		}
		check, e := sql.Open("sqlite", retained)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = check.Close() }()
		var marker, ok string
		if e = check.QueryRow(readCheck).Scan(&marker); e != nil {
			t.Fatal(e)
		}
		if _, valid := a.ReadCheck(marker); !valid {
			t.Fatal("old key did not validate the recovery snapshot")
		}
		if e = check.QueryRow("PRAGMA integrity_check").Scan(&ok); e != nil || ok != "ok" {
			t.Fatal("invalid recovery snapshot")
		}
	})
}
func TestS1_6RecoveryOwnershipAndDirectoryVerification(t *testing.T) {
	dir := privateStoreDir(t)
	f, e := os.Open(dir) // #nosec G304 -- Only the empty private directory created by this test.
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e = (&Store{guard: f, dir: dir}).checkedDir(); e == nil {
		t.Fatal("closed directory descriptor accepted")
	}
	file := filepath.Join(dir, "one")
	if e = os.WriteFile(file, []byte("synthetic"), 0600); e != nil {
		t.Fatal(e)
	}
	id, e := os.Stat(file)
	if e != nil {
		t.Fatal(e)
	}
	for _, n := range []string{filepath.Join(dir, "missing"), dir} {
		if (ownedSnapshot{path: n, identity: id}).discard() {
			t.Fatal("removed unrelated snapshot path")
		}
	}
	dInfo, e := os.Stat(dir)
	if e != nil {
		t.Fatal(e)
	}
	if (ownedSnapshot{path: dir, identity: dInfo}).discard() {
		t.Fatal("non-empty directory removed as a snapshot")
	}
	s := newStore(t)
	a, b := fixtureKey(t), fixtureKey(t)
	if e = s.CheckKey(t.Context(), a); e != nil {
		t.Fatal(e)
	}
	plain := secrets.New([]byte("disposable directory boundary"))
	defer plain.Wipe()
	enc, e := secrets.Seal(a, "variable.value_enc", 1, plain)
	if e != nil {
		t.Fatal(e)
	}
	secureRow(t, s, "variable", map[string]any{"scope_type": "global", "value_enc": enc})
	original := s.dir
	different := privateStoreDir(t)
	out, e := s.Rekey(t.Context(), a, b, func(p string, i int64, v string) (string, error) {
		s.dir = different
		return secrets.Rewrap(a, b, p, i, v)
	})
	s.dir = original
	if e == nil || out != "" || s.CheckKey(t.Context(), a) != nil {
		t.Fatal("changing the configured directory before commit did not roll back")
	}
	if list, e := os.ReadDir(different); e != nil || len(list) != 0 {
		t.Fatal("replacement directory modified")
	}
}
func TestS1_6ManagedOpenAndBackupFailures(t *testing.T) {
	d := privateStoreDir(t)
	if _, e := ManagedOpen(d, true); e == nil || !strings.Contains(e.Error(), "existing main.db") {
		t.Fatal("rekey invented a database or failed for another reason")
	}
	link := filepath.Join(t.TempDir(), "link")
	if e := os.Symlink(d, link); e != nil {
		t.Fatal(e)
	}
	if _, e := ManagedOpen(link, false); e == nil {
		t.Fatal("symlinked data directory locked")
	}
	if e := os.Mkdir(filepath.Join(d, "main.db"), 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := ManagedOpen(d, false); e == nil {
		t.Fatal("unusable data file")
	}
	s := newStore(t)
	original := s.dir
	s.dir = filepath.Join(d, "absent")
	if _, e := backupMain(t.Context(), s.dir, "fixture-generation"); e == nil {
		t.Fatal("missing snapshot directory")
	}
	s.dir = d
	if _, e := backupMain(t.Context(), s.dir, "fixture-generation"); e == nil {
		t.Fatal("failed source copy reported as backup")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if e := copyOnline(canceled, original, "unused"); e == nil {
		t.Fatal("canceled source opened")
	}
	if e := copyOnline(t.Context(), original, "file:"+filepath.Join(d, "no-parent", "backup")); e == nil {
		t.Fatal("unwritable backup target")
	}
	if e := syncDirectory(filepath.Join(d, "absent")); e == nil {
		t.Fatal("directory sync ignored")
	}
}
func TestS1_6VerifiedBackupPublication(t *testing.T) {
	d := t.TempDir()
	uri := func(p string) string { return (&url.URL{Scheme: "file", Path: p}).String() }
	f, e := os.CreateTemp(d, ".servox-rekey-*.tmp")
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = f.Close() }()
	if _, e := publishSnapshot(t.Context(), d, f, uri(filepath.Join(d, "no-file")), "generation"); e == nil {
		t.Fatal("missing copy published")
	}
	db, e := sql.Open("sqlite", uri(f.Name()))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec("CREATE TABLE sample(i INTEGER CHECK(i>0)); PRAGMA ignore_check_constraints=ON; INSERT INTO sample VALUES(-1)"); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	t.Run("BUG-15 backup integrity includes SQL CHECK constraints", func(t *testing.T) {
		if e := verifySnapshot(t.Context(), uri(f.Name())); e == nil || !strings.Contains(e.Error(), "integrity") {
			t.Fatal("failed integrity result ignored", e)
		}
	})
	good := newStore(t)
	target := uri(filepath.Join(good.dir, "main.db"))
	if _, e := publishSnapshot(t.Context(), filepath.Join(d, "missing-dir"), f, target, "generation"); e == nil {
		t.Fatal("failed no-overwrite publication ignored")
	}
	if e := f.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e := publishSnapshot(t.Context(), d, f, target, "generation"); e == nil {
		t.Fatal("unsynchronized file published")
	}
}
func TestS1_6RotationFailsClosedAtEachBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, ddl string
		wrong     bool
	}{
		{"key marker missing", "DELETE FROM meta WHERE key='master_key_check'", true},
		{"write reservation denied", "CREATE TRIGGER stop_meta BEFORE UPDATE ON meta BEGIN SELECT RAISE(ABORT,'test failure'); END", false},
		{"malformed check", "DROP TABLE meta; CREATE TABLE meta(key TEXT,value TEXT); INSERT INTO meta VALUES('master_key_check',NULL)", false},
		{"missing encrypted table", "DROP TABLE variable", false},
		{"unreadable OIDC storage", "DROP TABLE setting", false},
		{"invalid row identifier", "DROP TABLE variable; CREATE TABLE variable(id TEXT,value_enc TEXT); INSERT INTO variable VALUES('not-an-id','sealed')", false},
		{"conflicting temporary table", "CREATE TEMP TABLE rekey_values(x INTEGER)", false},
		{"failed set-based update", "CREATE TRIGGER stop_write BEFORE UPDATE ON variable BEGIN SELECT RAISE(ABORT,'test failure'); END", false},
		{"backup failed", "", false}, {"new check failed", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			a, b := fixtureKey(t), fixtureKey(t)
			if e := s.CheckKey(t.Context(), a); e != nil {
				t.Fatal(e)
			}
			if tc.name == "failed set-based update" {
				secureRow(t, s, "variable", map[string]any{"scope_type": "global", "value_enc": "test-shaped input"})
			}
			if tc.ddl != "" {
				if _, e := s.main.Exec(tc.ddl); e != nil {
					t.Fatal(e)
				}
			}
			if tc.name == "backup failed" {
				s.dir = filepath.Join(t.TempDir(), "absent")
			}
			var next KeyCheck = b
			if tc.name == "new check failed" {
				next = unavailableCheck{}
			}
			_, e := s.Rekey(t.Context(), a, next, func(string, int64, string) (string, error) { return "test-shaped result", nil })
			if e == nil || errors.Is(e, ErrWrongKey) != tc.wrong {
				t.Fatalf("incorrect failure: %v", e)
			}
			if tc.name == "failed set-based update" || tc.name == "new check failed" {
				if e = s.CheckKey(t.Context(), a); e != nil {
					t.Fatal("old marker not preserved", e)
				}
			}
		})
	}
}

func TestS1_6UnknownSealedOIDCRemainsUntouched(t *testing.T) {
	s := newStore(t)
	a, b := fixtureKey(t), fixtureKey(t)
	if e := s.CheckKey(t.Context(), a); e != nil {
		t.Fatal(e)
	}
	v := secrets.New([]byte("disposable oidc value"))
	defer v.Wipe()
	enc, e := secrets.Seal(a, "fixture.undocumented-oidc", 0, v)
	if e != nil {
		t.Fatal(e)
	}
	body, _ := json.Marshal(map[string]any{"issuer": "https://example.invalid", "nested": []any{map[string]string{"opaque": enc}}})
	if e = s.PutSetting(t.Context(), "oidc", body); e != nil {
		t.Fatal(e)
	}
	var original string
	if e = s.main.QueryRow(readCheck).Scan(&original); e != nil {
		t.Fatal(e)
	}
	backup, e := s.Rekey(t.Context(), a, b, func(string, int64, string) (string, error) {
		t.Fatal("OIDC guard must run before rotation")
		return "", nil
	})
	if e == nil || !strings.Contains(e.Error(), "OIDC") || backup != "" {
		t.Fatalf("unhandled configuration reported success: %v", e)
	}
	kept, ok, e := s.GetSetting(t.Context(), "oidc")
	if e != nil || !ok || !bytes.Equal(kept, body) {
		t.Fatal("setting changed")
	}
	var now string
	if e = s.main.QueryRow(readCheck).Scan(&now); e != nil || now != original || s.CheckKey(t.Context(), a) != nil || !errors.Is(s.CheckKey(t.Context(), b), ErrWrongKey) {
		t.Fatal("key check changed")
	}
	if _, e = s.main.Exec("DELETE FROM meta WHERE key='master_key_check'"); e != nil {
		t.Fatal(e)
	}
	if e = s.CheckKey(t.Context(), b); !errors.Is(e, ErrWrongKey) {
		t.Fatal("claimed unmarked store with an existing sealed OIDC value")
	}
	if e = s.PutSetting(t.Context(), "oidc", json.RawMessage("{\"issuer\":\"https://example.invalid\",\"enabled\":false}")); e != nil {
		t.Fatal(e)
	}
	if e = s.CheckKey(t.Context(), a); e != nil {
		t.Fatal("unsealed settings incorrectly blocked adoption")
	}
	if _, e = s.Rekey(t.Context(), a, b, func(string, int64, string) (string, error) {
		t.Fatal("unsealed setting was treated as a protected column")
		return "", nil
	}); e != nil {
		t.Fatal(e)
	}
}
