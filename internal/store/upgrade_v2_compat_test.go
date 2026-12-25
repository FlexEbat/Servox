package store

import (
	"bytes"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"servox/internal/audit"
	"servox/internal/secrets"
	"servox/internal/validate"
	"testing"
	"time"
)

func legacyV1Fixture(t *testing.T, checked bool) (string, *sql.DB, *sql.DB, secrets.Secret) {
	t.Helper()
	dir := privateStoreDir(t)
	main, e := openFile(filepath.Join(dir, "main.db"))
	if e != nil {
		t.Fatal(e)
	}
	metrics, e := openFile(filepath.Join(dir, "metrics.db"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = main.Close(); _ = metrics.Close() })
	if e = migrate(main, mainV1); e != nil {
		t.Fatal(e)
	}
	if e = migrate(metrics, metricsV1); e != nil {
		t.Fatal(e)
	}
	key := fixtureKey(t)
	if checked {
		check, e := key.NewCheck("")
		if e != nil {
			t.Fatal(e)
		}
		if _, e = main.Exec(writeCheck, check); e != nil {
			t.Fatal(e)
		}
	}
	return dir, main, metrics, key
}

func TestMainV2UpgradeIncludesCommittedWALAndRestorableV1Backup(t *testing.T) {
	dir, main, metrics, key := legacyV1Fixture(t, true)
	fixture := &Store{main: main, metrics: metrics, mainVersion: 1}
	now := time.Unix(1_700_000_000, 0).UTC()
	if _, e := main.Exec("PRAGMA wal_autocheckpoint=0; PRAGMA wal_checkpoint(TRUNCATE)"); e != nil {
		t.Fatal(e)
	}
	var id, userID int64
	var oldDraft ServiceKeyDraft
	canary := secrets.New([]byte("synthetic-v1-totp-canary"))
	defer canary.Wipe()
	if e := fixture.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		u, e := tx.CreateUser(NewUser{Profile: validate.UserInput{Username: "fixture", Locale: "ru", Theme: "system", Timezone: "UTC"}, Role: RoleAdmin, Hash: "synthetic hash"}, now)
		if e != nil {
			return e
		}
		userID = u.ID
		enc, e := secrets.Seal(key, "user.totp_secret_enc", u.ID, canary)
		if e != nil {
			return e
		}
		if e = tx.SetSeed(u.ID, enc, true, -1); e != nil {
			return e
		}
		if e = tx.CreateSession(Session{ID: "synthetic-session-digest", UserID: u.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), StepUpUntil: now.Add(time.Minute)}); e != nil {
			return e
		}
		if _, e = tx.CreateToken(APIToken{UserID: u.ID, Name: "fixture token", Prefix: "fixture", Role: RoleAdmin, Allow: []string{}, ExpiresAt: stamp(now.Add(time.Hour)), CreatedAt: stamp(now)}, "synthetic-token-digest"); e != nil {
			return e
		}
		card := pinnedKeyCard(t, tx, "legacy key fixture", now)
		id = card.ID
		oldDraft, e = tx.IssueServiceKeyDraft(id, card.EndpointRevision, card.Name, key, now)
		if e != nil {
			return e
		}
		if e = tx.PutSetting(tx.ctx, "retention.jobs_days", []byte("54")); e != nil {
			return e
		}
		_, e = tx.AppendAudit(audit.Record{Action: "fixture", ActorType: "system", At: stamp(now), Result: "ok", ServerID: id})
		return e
	}); e != nil {
		t.Fatal(e)
	}
	if _, e := metrics.Exec("INSERT INTO metric_def(id,name,is_core) VALUES(1,'fixture',1); INSERT INTO sample_raw(server_id,metric_id,ts,value) VALUES(1,1,1,42)"); e != nil {
		t.Fatal(e)
	}
	wal, e := os.Stat(filepath.Join(dir, "main.db-wal"))
	if e != nil || wal.Size() <= 32 {
		t.Fatal("fixture had no committed WAL")
	}
	var oldCipher string
	if e = main.QueryRow("SELECT private_key_enc FROM server_credential WHERE server_id=?", id).Scan(&oldCipher); e != nil {
		t.Fatal(e)
	}
	s, e := OpenForServe(t.Context(), dir, key)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = s.Close() }()
	check := func(st *Store, wantVersion int) {
		t.Helper()
		if st.SchemaVersion() != wantVersion {
			t.Fatal("incorrect schema", st.SchemaVersion())
		}
		if e := st.VerifyKey(t.Context(), key); e != nil {
			t.Fatal(e)
		}
		if e := st.AuthTransaction(t.Context(), func(tx *AuthTx) error {
			user, ok, e := tx.GetUser(userID)
			if e != nil || !ok || user.Username != "fixture" {
				t.Fatal("user lost", e)
			}
			sess, ok, e := tx.GetSession("synthetic-session-digest")
			if e != nil || !ok || sess.UserID != userID || !sess.StepUpUntil.Equal(now.Add(time.Minute)) {
				t.Fatal("session lost", e)
			}
			token, ok, e := tx.TokenByHash("synthetic-token-digest")
			if e != nil || !ok || token.UserID != userID {
				t.Fatal("token lost", e)
			}
			d, e := tx.ServiceKeyDraft(id)
			if e != nil || d != oldDraft {
				t.Fatal("draft lost", e)
			}
			var enc string
			if e = tx.db.QueryRowContext(tx.ctx, "SELECT private_key_enc FROM server_credential WHERE server_id=?", id).Scan(&enc); e != nil || enc != oldCipher {
				t.Fatal("ciphertext changed")
			}
			var totp string
			if e = tx.db.QueryRowContext(tx.ctx, "SELECT totp_secret_enc FROM user WHERE id=?", userID).Scan(&totp); e != nil {
				return e
			}
			secret, e := secrets.Open(key, "user.totp_secret_enc", userID, totp)
			if e != nil {
				return e
			}
			defer secret.Wipe()
			if !bytes.Equal(secret.Reveal(), canary.Reveal()) {
				t.Fatal("encrypted TOTP changed")
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		v, e := st.VerifyAuditChain(t.Context())
		if e != nil || !v.OK || v.OKThrough != 1 {
			t.Fatal("audit changed", e)
		}
	}
	check(s, 2)
	var count, metricVersion int
	var value float64
	if e = s.main.QueryRow("SELECT count(*) FROM server_credential_candidate").Scan(&count); e != nil || count != 0 {
		t.Fatal("migration manufactured candidate")
	}
	if e = s.metrics.QueryRow("PRAGMA user_version").Scan(&metricVersion); e != nil || metricVersion != 1 {
		t.Fatal("metrics changed schema")
	}
	if e = s.metrics.QueryRow("SELECT value FROM sample_raw").Scan(&value); e != nil || value != 42 {
		t.Fatal("metrics lost")
	}
	if _, e = readVersion(s.main); e == nil {
		t.Fatal("v1 reader accepted v2 main")
	}
	backup := filepath.Join(dir, migrationBackupName)
	raw, e := os.ReadFile(backup) // #nosec G304 -- known backup in this test's private synthetic directory.
	if e != nil || bytes.Contains(raw, canary.Reveal()) || bytes.Contains(raw, []byte(hex.EncodeToString(canary.Reveal()))) {
		t.Fatal("backup missing or exposed plaintext")
	}
	restore := privateStoreDir(t)
	if e = os.WriteFile(filepath.Join(restore, "main.db"), raw, 0600); e != nil { // #nosec G703 -- The restore path is a private directory created by this synthetic test.
		t.Fatal(e)
	}
	rm, e := openFile(filepath.Join(restore, "metrics.db"))
	if e != nil {
		t.Fatal(e)
	}
	if e = migrate(rm, metricsV1); e != nil {
		t.Fatal(e)
	}
	if e = rm.Close(); e != nil {
		t.Fatal(e)
	}
	old, e := OpenExisting(restore)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = old.Close() }()
	check(old, 1)
	if _, e = os.Stat(filepath.Join(restore, migrationBackupName)); !os.IsNotExist(e) {
		t.Fatal("restore read silently migrated")
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	second, e := OpenForServe(t.Context(), dir, key)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = second.Close() }()
	check(second, 2)
	again, e := os.ReadFile(backup) // #nosec G304 -- fixed test-owned recovery file.
	if e != nil || !bytes.Equal(again, raw) {
		t.Fatal("restart changed migration backup")
	}
}

func TestMainV2LegacyAdministrativeModesDoNotMigrate(t *testing.T) {
	dir, main, metrics, key := legacyV1Fixture(t, true)
	if e := main.Close(); e != nil {
		t.Fatal(e)
	}
	if e := metrics.Close(); e != nil {
		t.Fatal(e)
	}
	for _, open := range []func(string) (*Store, error){OpenExisting, OpenForAdmin, func(d string) (*Store, error) { return ManagedOpen(d, true) }} {
		s, e := open(dir)
		if e != nil {
			t.Fatal(e)
		}
		if s.SchemaVersion() != 1 || s.VerifyKey(t.Context(), key) != nil {
			t.Fatal("admin/rekey opened wrong version")
		}
		if _, e = s.main.Query("SELECT * FROM server_credential_candidate"); e == nil {
			t.Fatal("admin/rekey migrated existing v1")
		}
		if e = s.Close(); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := VerifyExistingAudit(t.Context(), dir); e != nil {
		t.Fatal("audit refused supported v1", e)
	}
	if s, e := Open(dir); s != nil || !errors.Is(e, ErrWrongKey) {
		t.Fatal("v1 upgraded without key", e)
	}
	if _, e := os.Stat(filepath.Join(dir, migrationBackupName)); !os.IsNotExist(e) {
		t.Fatal("no-upgrade path created migration backup")
	}
}

func TestMainV2BlockedBySharedServingLockOrExistingRecovery(t *testing.T) {
	dir, main, metrics, key := legacyV1Fixture(t, true)
	if e := main.Close(); e != nil {
		t.Fatal(e)
	}
	if e := metrics.Close(); e != nil {
		t.Fatal(e)
	}
	hold, e := OpenExisting(dir)
	if e != nil {
		t.Fatal(e)
	}
	if s, e := OpenForServe(t.Context(), dir, key); s != nil || e == nil {
		t.Fatal("migrated under another serving lock")
	}
	backup := filepath.Join(dir, migrationBackupName)
	if _, e = os.Lstat(backup); !os.IsNotExist(e) {
		t.Fatal("blocked migration published backup")
	}
	if e = hold.Close(); e != nil {
		t.Fatal(e)
	}
	for _, symlink := range []bool{false, true} {
		existing := []byte("synthetic retained recovery")
		preserved := backup
		if symlink {
			preserved = filepath.Join(dir, "operator-copy")
		}
		if e = os.WriteFile(preserved, existing, 0600); e != nil {
			t.Fatal(e)
		}
		if symlink {
			if e = os.Symlink(preserved, backup); e != nil {
				t.Fatal(e)
			}
		}
		if s, e := OpenForServe(t.Context(), dir, key); s != nil || !errors.Is(e, os.ErrExist) {
			t.Fatal("existing recovery overwritten/ignored", e)
		}
		data, e := os.ReadFile(preserved) // #nosec G304 -- only test-owned files inside the private temporary fixture.
		if e != nil || !bytes.Equal(data, existing) {
			t.Fatal("existing recovery modified")
		}
		if e = os.Remove(backup); e != nil {
			t.Fatal(e)
		}
		if symlink {
			if e = os.Remove(preserved); e != nil {
				t.Fatal(e)
			}
		}
		old, e := OpenExisting(dir)
		if e != nil {
			t.Fatal(e)
		}
		if old.SchemaVersion() != 1 {
			t.Fatal("failed upgrade stamped v2")
		}
		if e = old.Close(); e != nil {
			t.Fatal(e)
		}
	}
}

func TestMainV2RefusesIncompleteAndMalformedVersions(t *testing.T) {
	for _, tc := range []struct{ name, db, sql string }{
		{"main future", "main.db", "PRAGMA user_version=3"},
		{"metrics future", "metrics.db", "PRAGMA user_version=2"},
		{"mixed markers", "main.db", "UPDATE meta SET value='1' WHERE key='schema_version'"},
		{"missing table", "main.db", "DROP TABLE server_credential_candidate"},
		{"wrong candidate", "main.db", "DROP TABLE server_credential_candidate;CREATE TABLE server_credential_candidate(id INTEGER)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := privateStoreDir(t)
			s, e := Open(dir)
			if e != nil {
				t.Fatal(e)
			}
			key := fixtureKey(t)
			if e = s.CheckKey(t.Context(), key); e != nil {
				t.Fatal(e)
			}
			if e = s.Close(); e != nil {
				t.Fatal(e)
			}
			db, e := connectFile(filepath.Join(dir, tc.db))
			if e != nil {
				t.Fatal(e)
			}
			if _, e = db.Exec(tc.sql); e != nil {
				t.Fatal(e)
			}
			if e = db.Close(); e != nil {
				t.Fatal(e)
			}
			if s, e = OpenForServe(t.Context(), dir, key); s != nil || e == nil {
				t.Fatal("malformed current version opened")
			}
			if _, e = os.Stat(filepath.Join(dir, migrationBackupName)); !os.IsNotExist(e) {
				t.Fatal("malformed version created backup")
			}
		})
	}
}

func TestMainV2RekeyPreservesLegacyVersionWithoutMigration(t *testing.T) {
	dir, main, metrics, old := legacyV1Fixture(t, true)
	next := fixtureKey(t)
	secret := secrets.New([]byte("synthetic-v1-rekey-canary"))
	defer secret.Wipe()
	value, e := secrets.Seal(old, "variable.value_enc", 1, secret)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = main.Exec("INSERT INTO variable(id,name,scope_type,scope_id,value_enc,is_secret,updated_by,updated_at) VALUES(1,'fixture','global',NULL,?,1,0,'')", value); e != nil {
		t.Fatal(e)
	}
	if e = main.Close(); e != nil {
		t.Fatal(e)
	}
	if e = metrics.Close(); e != nil {
		t.Fatal(e)
	}
	s, e := ManagedOpen(dir, true)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = s.Close() }()
	backup, e := s.Rekey(t.Context(), old, next, func(p string, i int64, v string) (string, error) { return secrets.Rewrap(old, next, p, i, v) })
	if e != nil || backup == "" || s.SchemaVersion() != 1 {
		t.Fatal("legacy rekey failed or upgraded schema", e)
	}
	var enc string
	if e = s.main.QueryRow("SELECT value_enc FROM variable WHERE id=1").Scan(&enc); e != nil {
		t.Fatal(e)
	}
	opened, e := secrets.Open(next, "variable.value_enc", 1, enc)
	if e != nil {
		t.Fatal(e)
	}
	defer opened.Wipe()
	if !bytes.Equal(opened.Reveal(), secret.Reveal()) || s.VerifyKey(t.Context(), next) != nil {
		t.Fatal("legacy secret changed")
	}
	if _, e = os.Stat(filepath.Join(dir, migrationBackupName)); !os.IsNotExist(e) {
		t.Fatal("legacy rekey produced migration backup")
	}
	if n, e := readVersion(s.main); e != nil || n != 1 {
		t.Fatal("legacy marker changed")
	}
}

func TestMainV2LegacyProtectedStoreRefusesUnknownKeyBeforeRepair(t *testing.T) {
	for _, mode := range []string{"wrong key", "no master check"} {
		t.Run(mode, func(t *testing.T) {
			dir, main, metrics, key := legacyV1Fixture(t, mode == "wrong key")
			// A recognized unversioned shape with protected authentication data.
			if _, e := main.Exec("DELETE FROM meta WHERE key='schema_version'; PRAGMA user_version=0"); e != nil {
				t.Fatal(e)
			}
			fixture := &Store{main: main}
			if e := fixture.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				_, e := tx.CreateUser(NewUser{Profile: validate.UserInput{Username: "fixture", Locale: "ru", Theme: "system", Timezone: "UTC"}, Role: RoleAdmin, Hash: "fixture protected hash"}, time.Now())
				return e
			}); e != nil {
				t.Fatal(e)
			}
			if e := main.Close(); e != nil {
				t.Fatal(e)
			}
			if e := metrics.Close(); e != nil {
				t.Fatal(e)
			}
			use := key
			if mode == "wrong key" {
				use = fixtureKey(t)
			}
			if s, e := OpenForServe(t.Context(), dir, use); s != nil || !errors.Is(e, ErrWrongKey) {
				t.Fatal("unversioned protected storage repaired with invalid verifier", e)
			}
			db, e := connectFile(filepath.Join(dir, "main.db"))
			if e != nil {
				t.Fatal(e)
			}
			defer func() { _ = db.Close() }()
			n, e := readVersion(db)
			if e != nil || n != 0 {
				t.Fatal("unverified legacy schema changed")
			}
			if _, e = os.Stat(filepath.Join(dir, migrationBackupName)); !os.IsNotExist(e) {
				t.Fatal("unverified legacy storage was copied")
			}
		})
	}
}
