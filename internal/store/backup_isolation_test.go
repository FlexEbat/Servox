package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"servox/internal/secrets"
	"strings"
	"testing"
)

// A real committed WAL can be replayed over a different database of the same
// shape when its basename is reused. Recovery names must reserve the entire
// SQLite file family, not just the main filename.
func TestMainV2OrphanWALCannotOverlayRecovery(t *testing.T) {
	t.Run("BUG-59 committed orphan WAL cannot overlay the recovery file", func(t *testing.T) {
		dir, main, metrics, key := legacyV1Fixture(t, true)
		if _, e := main.Exec("INSERT INTO setting(key,value) VALUES('retention.jobs_days','54')"); e != nil {
			t.Fatal(e)
		}
		if e := main.Close(); e != nil {
			t.Fatal(e)
		}
		if e := metrics.Close(); e != nil {
			t.Fatal(e)
		}
		scratch := filepath.Join(t.TempDir(), "other.db")
		u := (&url.URL{Scheme: "file", Path: scratch}).String()
		if e := copyOnline(t.Context(), dir, u); e != nil {
			t.Fatal(e)
		}
		other, e := sql.Open("sqlite", u+"?mode=rw")
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = other.Close() }()
		other.SetMaxOpenConns(1)
		if _, e = other.Exec("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; UPDATE setting SET value='56' WHERE key='retention.jobs_days'"); e != nil {
			t.Fatal(e)
		}
		wal, e := os.ReadFile(scratch + "-wal") // #nosec G304 -- Exact synthetic scratch path in this test's TempDir.
		if e != nil || len(wal) < 32 {
			t.Fatal("fixture did not produce committed WAL", e)
		}
		// Negative control: the same committed WAL actually overlays a
		// basename opened by an ordinary SQLite connection. The immutable
		// verification mode reads the baseline and leaves that WAL alone.
		for _, immutable := range []bool{false, true} {
			control := filepath.Join(t.TempDir(), "control.db")
			controlURI := (&url.URL{Scheme: "file", Path: control}).String()
			if e = copyOnline(t.Context(), dir, controlURI); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(control+"-wal", wal, 0600); e != nil {
				t.Fatal(e)
			} // #nosec G703 -- Synthetic control database and companion are created inside a fresh test directory.
			db, e := sql.Open("sqlite", snapshotDSN(controlURI, immutable))
			if e != nil {
				t.Fatal(e)
			}
			var value string
			readErr := db.QueryRow("SELECT value FROM setting WHERE key='retention.jobs_days'").Scan(&value)
			closeErr := db.Close()
			expected := "56"
			if immutable {
				expected = "54"
			}
			if readErr != nil || closeErr != nil || value != expected {
				t.Fatal("WAL overlay control did not distinguish immutable verification", value, readErr, closeErr)
			}
			if immutable {
				unchanged, e := os.ReadFile(control + "-wal")
				if e != nil || !bytes.Equal(unchanged, wal) {
					t.Fatal("immutable verification modified the foreign WAL", e)
				}
			} // #nosec G304 -- Exact synthetic control companion path.
		}
		dest := filepath.Join(dir, migrationBackupName)
		orphan := dest + "-wal"
		if e = os.WriteFile(orphan, wal, 0600); e != nil { // #nosec G703 -- Exact synthetic companion inside this private fixture directory.
			t.Fatal(e)
		}
		before, e := os.Lstat(orphan)
		if e != nil {
			t.Fatal(e)
		}
		s, e := OpenForServe(t.Context(), dir, key)
		if s != nil {
			_ = s.Close()
		}
		if s != nil || !errors.Is(e, os.ErrExist) || !strings.Contains(e.Error(), migrationBackupName) {
			t.Fatalf("orphan WAL did not refuse migration and return recovery path: %v", e)
		}
		if _, e = os.Lstat(dest); !os.IsNotExist(e) {
			t.Fatal("source upgrade published database over orphan WAL")
		}
		after, e := os.Lstat(orphan)
		if e != nil || !os.SameFile(before, after) {
			t.Fatal("foreign WAL replaced or removed", e)
		}
		got, e := os.ReadFile(orphan) // #nosec G304 -- Exact synthetic companion path.
		if e != nil || !bytes.Equal(got, wal) {
			t.Fatal("foreign WAL changed", e)
		}
		s, e = OpenExisting(dir)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = s.Close() }()
		value, found, e := s.GetSetting(t.Context(), "retention.jobs_days")
		if e != nil || !found || string(value) != "54" || s.SchemaVersion() != 1 || s.VerifyKey(t.Context(), key) != nil {
			t.Fatal("refusal changed original storage", e)
		}
	})
}

func TestBackupPreflightRefusesAllSQLiteCompanions(t *testing.T) {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		for _, symlink := range []bool{false, true} {
			t.Run("BUG-59 "+suffix+map[bool]string{true: " symlink", false: " regular"}[symlink], func(t *testing.T) {
				dir := privateStoreDir(t)
				dest := recoveryPath(dir, "synthetic generation")
				foreign := dest + suffix
				data := []byte("independent recovery companion")
				if symlink {
					if e := os.Symlink(filepath.Join(dir, "absent"), foreign); e != nil {
						t.Fatal(e)
					}
				} else if e := os.WriteFile(foreign, data, 0600); e != nil {
					t.Fatal(e)
				}
				before, e := os.Lstat(foreign)
				if e != nil {
					t.Fatal(e)
				}
				// Deliberately missing source; this must refuse BEFORE backup work.
				snap, e := backupMain(t.Context(), dir, "synthetic generation")
				if !errors.Is(e, os.ErrExist) || snap.path != dest || snap.identity != nil || snap.discard() {
					t.Fatal("foreign companion not refused", e)
				}
				after, e := os.Lstat(foreign)
				if e != nil || !os.SameFile(before, after) {
					t.Fatal("foreign companion replaced or removed", e)
				}
				names, e := os.ReadDir(dir)
				if e != nil || len(names) != 1 {
					t.Fatal("backup preflight touched source or allocated a file", e)
				}
			})
		}
	}
}

func TestBackupLateCompanionRefusesPublication(t *testing.T) {
	t.Run("BUG-59 a companion appearing during verification blocks publication", func(t *testing.T) {
		source := newStore(t)
		dir := privateStoreDir(t)
		f, e := os.CreateTemp(dir, "snapshot-")
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = f.Close() }()
		uri := (&url.URL{Scheme: "file", Path: f.Name()}).String()
		if e = copyOnline(t.Context(), source.dir, uri); e != nil {
			t.Fatal(e)
		}
		dest := filepath.Join(dir, "finished.db")
		foreign := dest + "-journal"
		data := []byte("unrelated journal")
		verify := func(ctx context.Context, uri string, immutable bool) error {
			if e := verifySnapshotMode(ctx, uri, immutable); e != nil {
				return e
			}
			return os.WriteFile(foreign, data, 0600)
		}
		snap, e := publishSnapshotAt(t.Context(), dir, f, uri, dest, verify)
		if !errors.Is(e, os.ErrExist) || snap.path != dest || snap.identity != nil || snap.discard() {
			t.Fatal("late foreign companion not refused", e)
		}
		if _, e = os.Lstat(dest); !os.IsNotExist(e) {
			t.Fatal("published over foreign companion")
		}
		got, e := os.ReadFile(foreign) // #nosec G304 -- Exact synthetic companion path.
		if e != nil || !bytes.Equal(got, data) {
			t.Fatal("foreign companion was modified", e)
		}
	})
}

// Replacement deliberately unlinks only a synthetic published basename. The
// verified second link must survive both pre- and post-commit failures.
type snapshotReplacement struct {
	own, foreign os.FileInfo
	alias, path  string
	data         []byte
}

func replaceFixtureSnapshot(dir, path string) (replacement snapshotReplacement, err error) {
	replacement.path = path
	replacement.own, err = os.Lstat(path)
	if err != nil {
		return replacement, err
	}
	candidates, err := filepath.Glob(filepath.Join(dir, ".servox-backup-*.tmp"))
	if err != nil {
		return replacement, err
	}
	for _, candidate := range candidates {
		if st, e := os.Lstat(candidate); e == nil && os.SameFile(st, replacement.own) {
			replacement.alias = candidate
			break
		}
	}
	if replacement.alias == "" {
		return replacement, errors.New("private verified recovery alias not retained")
	}
	if err = os.Remove(path); err != nil {
		return replacement, err
	}
	replacement.data = []byte("unrelated private recovery file")
	if err = os.WriteFile(path, replacement.data, 0600); err != nil {
		return replacement, err
	}
	replacement.foreign, err = os.Lstat(path)
	return replacement, err
}
func (r snapshotReplacement) assertRetained(t *testing.T, receipt string) {
	t.Helper()
	if r.alias == "" || !strings.Contains(receipt, filepath.Base(r.alias)) {
		t.Fatal("verified alias missing from failure receipt")
	}
	alias, e := os.Lstat(r.alias)
	if e != nil || !os.SameFile(alias, r.own) || alias.Mode().Perm() != 0600 {
		t.Fatal("lost verified backup inode", e)
	}
	foreign, e := os.Lstat(r.path)
	if e != nil || !os.SameFile(foreign, r.foreign) {
		t.Fatal("foreign recovery replacement removed", e)
	}
	data, e := os.ReadFile(r.path)
	if e != nil || !bytes.Equal(data, r.data) {
		t.Fatal("foreign recovery replacement modified", e)
	} // #nosec G304 -- Exact synthetic replacement path chosen inside a private fixture directory.
}

func TestMainV2BackupReplacementBeforeAndAfterCommit(t *testing.T) {
	for _, postcommit := range []bool{false, true} {
		t.Run("BUG-60 "+map[bool]string{false: "before commit", true: "after commit"}[postcommit], func(t *testing.T) {
			dir, main, metrics, key := legacyV1Fixture(t, true)
			if _, e := main.Exec("INSERT INTO setting(key,value) VALUES('retention.jobs_days','54')"); e != nil {
				t.Fatal(e)
			}
			if e := main.Close(); e != nil {
				t.Fatal(e)
			}
			if e := metrics.Close(); e != nil {
				t.Fatal(e)
			}
			s, e := ManagedOpen(dir, true)
			if e != nil {
				t.Fatal(e)
			}
			defer func() { _ = s.Close() }()
			anchor, e := s.checkedDir()
			if e != nil {
				t.Fatal(e)
			}
			info, e := os.Stat(filepath.Join(anchor, "main.db"))
			if e != nil {
				t.Fatal(e)
			}
			var r snapshotReplacement
			replace := func() error {
				var err error
				r, err = replaceFixtureSnapshot(dir, filepath.Join(dir, migrationBackupName))
				return err
			}
			var db *sql.DB
			if postcommit {
				db = sql.OpenDB(migrationCommitHook{failConnector: failConnector{base: s.main.Driver(), path: migrationDSN(anchor), f: &dbFault{}}, after: replace})
			} else {
				db = sql.OpenDB(authFixtureConnector{drv: s.main.Driver(), dsn: migrationDSN(anchor), before: func(q string) error {
					if q == mainV2 {
						return replace()
					}
					return nil
				}})
			}
			defer func() { _ = db.Close() }()
			db.SetMaxOpenConns(1)
			e = s.upgradeMainV2Transaction(t.Context(), key, db, anchor, info)
			if e == nil {
				t.Fatal("replaced recovery reported successful migration")
			}
			r.assertRetained(t, e.Error())
			want := 1
			if postcommit {
				want = 2
			}
			n, e := readVersionLimit(s.main, 2)
			if e != nil || n != want {
				t.Fatal("unexpected migration outcome", n, e)
			}
			if s.VerifyKey(t.Context(), key) != nil {
				t.Fatal("original key changed")
			}
			uri := (&url.URL{Scheme: "file", Path: r.alias}).String()
			if e = verifyMigrationSnapshot(t.Context(), uri, key); e != nil {
				t.Fatal("retained alias is not valid v1", e)
			}
			check, e := sql.Open("sqlite", snapshotDSN(uri, true))
			if e != nil {
				t.Fatal(e)
			}
			defer func() { _ = check.Close() }()
			var value string
			if e = check.QueryRow("SELECT value FROM setting WHERE key='retention.jobs_days'").Scan(&value); e != nil || value != "54" {
				t.Fatal("retained alias contains wrong source data", e)
			}
		})
	}
}

func TestRekeyBackupReplacementBeforeAndAfterCommit(t *testing.T) {
	for _, postcommit := range []bool{false, true} {
		t.Run("BUG-60 "+map[bool]string{false: "before commit", true: "after commit"}[postcommit], func(t *testing.T) {
			s := newStore(t)
			old, next := fixtureKey(t), fixtureKey(t)
			if e := s.CheckKey(t.Context(), old); e != nil {
				t.Fatal(e)
			}
			check, found, e := s.GetMeta(t.Context(), "master_key_check")
			if e != nil || !found {
				t.Fatal("fixture key check missing", e)
			}
			// Synthesize a single encrypted row that exercises the real rekey callback.
			cleartext := secrets.New([]byte("synthetic backup replacement marker"))
			defer cleartext.Wipe()
			sealed, e := secrets.Seal(old, "variable.value_enc", 1, cleartext)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.main.Exec("INSERT INTO variable(id,name,scope_type,scope_id,value_enc,is_secret,updated_by,updated_at) VALUES(1,'fixture','global',NULL,?,1,0,'')", sealed); e != nil {
				t.Fatal(e)
			}
			var r snapshotReplacement
			replace := func() error {
				var err error
				r, err = replaceFixtureSnapshot(s.dir, recoveryPath(s.dir, check))
				return err
			}
			actual := s.main
			if postcommit {
				anchor, e := s.checkedDir()
				if e != nil {
					t.Fatal(e)
				}
				hooked := sql.OpenDB(migrationCommitHook{failConnector: failConnector{base: actual.Driver(), path: migrationDSN(anchor), f: &dbFault{}}, after: replace})
				s.main = hooked
				defer func() { s.main = actual; _ = hooked.Close() }()
			}
			receipt, e := s.Rekey(t.Context(), old, next, func(p string, i int64, v string) (string, error) {
				if !postcommit {
					if e := replace(); e != nil {
						return "", e
					}
				}
				return secrets.Rewrap(old, next, p, i, v)
			})
			if e == nil {
				t.Fatal("rekey reported successful with replaced recovery")
			}
			r.assertRetained(t, receipt)
			expected := old
			if postcommit {
				expected = next
			}
			if e = s.VerifyKey(t.Context(), expected); e != nil {
				t.Fatal("wrong source key outcome", e)
			}
			uri := (&url.URL{Scheme: "file", Path: r.alias}).String()
			if e = verifySnapshot(t.Context(), uri); e != nil {
				t.Fatal("retained rekey backup invalid", e)
			}
			db, e := sql.Open("sqlite", snapshotDSN(uri, true))
			if e != nil {
				t.Fatal(e)
			}
			defer func() { _ = db.Close() }()
			var retainedCheck, retained string
			if e = db.QueryRow(readCheck).Scan(&retainedCheck); e != nil || retainedCheck != check {
				t.Fatal("retained key check changed", e)
			}
			if e = db.QueryRow("SELECT value_enc FROM variable WHERE id=1").Scan(&retained); e != nil || retained != sealed {
				t.Fatal("retained encrypted value changed", e)
			}
		})
	}
}

func TestBackupPublishedCompanionKeepsPrivateAlias(t *testing.T) {
	t.Run("BUG-59 published companion leaves the verified private alias intact", func(t *testing.T) {
		source := newStore(t)
		dir := source.dir
		dest := filepath.Join(dir, "recovery.db")
		foreign := dest + "-shm"
		data := []byte("independent foreign companion")
		snap, e := backupAt(t.Context(), source.dir, dest, func(ctx context.Context, uri string, immutable bool) error {
			if e := verifySnapshotMode(ctx, uri, immutable); e != nil {
				return e
			}
			if immutable {
				return os.WriteFile(foreign, data, 0600)
			}
			return nil
		})
		if !errors.Is(e, os.ErrExist) || snap.identity == nil || snap.staging == "" || snap.discard() {
			t.Fatal("late published companion not refused", e)
		}
		if snap.receipt() != snap.staging {
			t.Fatal("receipt does not point to isolated alias")
		}
		if e = ownedSnapshotPath(snap.staging, snap.identity); e != nil {
			t.Fatal("verified private alias was not retained", e)
		}
		got, e := os.ReadFile(foreign) // #nosec G304 -- Exact synthetic companion path.
		if e != nil || !bytes.Equal(got, data) {
			t.Fatal("foreign companion modified", e)
		}
		uri := (&url.URL{Scheme: "file", Path: snap.staging}).String()
		if e = verifySnapshot(t.Context(), uri); e != nil {
			t.Fatal("alias not independently readable", e)
		}
	})
}

func TestBackupTempCompanionsAndKernelNoReplace(t *testing.T) {
	dir := privateStoreDir(t)
	f, e := os.CreateTemp(dir, "snapshot-")
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = f.Close() }()
	name := f.Name()
	dest := name + ".published"
	info, e := f.Stat()
	if e != nil {
		t.Fatal(e)
	}
	// Even an orphan at the private temporary basename is refused before a
	// source backup opens or verification can replay a journal.
	foreign := name + "-wal"
	if e = os.WriteFile(foreign, []byte("independent WAL marker"), 0600); e != nil {
		t.Fatal(e)
	}
	uri := (&url.URL{Scheme: "file", Path: name}).String()
	if e = copyIsolatedSnapshot(t.Context(), dir, name, uri); !errors.Is(e, os.ErrExist) {
		t.Fatal("temporary companion not refused before copy", e)
	}
	never := func(context.Context, string, bool) error {
		t.Fatal("verified despite existing temporary companion")
		return nil
	}
	if snap, e := publishSnapshotAt(t.Context(), dir, f, uri, dest, never); !errors.Is(e, os.ErrExist) || snap.path != "" {
		t.Fatal("temporary companion not refused before verification", e)
	}
	if e = os.Remove(foreign); e != nil {
		t.Fatal(e)
	} // Test owns this synthetic marker; production never removes another entry.
	noop := func(context.Context, string, bool) error { return nil }
	if snap, e := publishSnapshotAt(t.Context(), dir, f, uri, "invalid\x00basename", noop); e == nil || snap.path != "" {
		t.Fatal("invalid recovery path accepted", e)
	}
	if snap, e := publishSnapshotAt(t.Context(), dir, f, uri, filepath.Join(dir, "absent", "dest"), noop); e == nil || snap.path != "" {
		t.Fatal("kernel link failure was not propagated", e)
	}
	if e = os.WriteFile(dest, []byte("foreign"), 0600); e != nil {
		t.Fatal(e)
	}
	if snap, e := linkSnapshot(name, dest, info); !errors.Is(e, os.ErrExist) || snap.path != dest || snap.identity != nil || snap.discard() {
		t.Fatal("kernel no-replace check not retained", e)
	}
	badIdentity, e := os.Lstat(dest)
	if e != nil {
		t.Fatal(e)
	}
	actualName := name + ".wrong-identity"
	if snap, e := linkSnapshot(name, actualName, badIdentity); e == nil || snap.identity == nil || snap.discard() {
		t.Fatal("post-link foreign identity accepted", e)
	}
	// Verification errors after publication retain both aliases until the
	// outcome is resolved; confirmed rollback can discard only those links.
	otherName := name + ".valid"
	snap, e := publishSnapshotAt(t.Context(), dir, f, uri, otherName, func(_ context.Context, _ string, immutable bool) error {
		if immutable {
			return errFixtureIO
		}
		return nil
	})
	if !errors.Is(e, errFixtureIO) || snap.path != otherName || snap.staging != name || !snap.discard() {
		t.Fatal("published verifier failure not handled", e)
	}
	if _, e = os.Lstat(otherName); !os.IsNotExist(e) {
		t.Fatal("confirmed rollback retained its own final name", e)
	}
	if _, e = os.Lstat(dest); e != nil {
		t.Fatal("foreign collision entry removed", e)
	}
}

func TestMainV2SourceIdentityJustBeforeCommit(t *testing.T) {
	dir, main, metrics, key := legacyV1Fixture(t, true)
	if e := main.Close(); e != nil {
		t.Fatal(e)
	}
	if e := metrics.Close(); e != nil {
		t.Fatal(e)
	}
	s, e := ManagedOpen(dir, true)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = s.Close() }()
	anchor, e := s.checkedDir()
	if e != nil {
		t.Fatal(e)
	}
	info, e := os.Stat(filepath.Join(anchor, "main.db"))
	if e != nil {
		t.Fatal(e)
	}
	moved := dir + "-detached"
	detached := false
	defer func() {
		if detached {
			if e := os.Rename(moved, dir); e != nil {
				t.Error(e)
			}
		}
	}()
	fkCheck := 0
	db := sql.OpenDB(authFixtureConnector{drv: s.main.Driver(), dsn: migrationDSN(anchor), before: func(q string) error {
		if q == "PRAGMA foreign_key_check" {
			fkCheck++
			if fkCheck == 2 {
				e := os.Rename(dir, moved)
				detached = e == nil
				return e
			}
		}
		return nil
	}})
	defer func() { _ = db.Close() }()
	e = s.upgradeMainV2Transaction(t.Context(), key, db, anchor, info)
	if e == nil || !detached {
		t.Fatal("source identity just before commit was not validated", e)
	}
	if e = os.Rename(moved, dir); e != nil {
		t.Fatal(e)
	}
	detached = false
	n, e := readVersionLimit(s.main, 2)
	if e != nil || n != 1 {
		t.Fatal("identity loss before commit did not roll back", n, e)
	}
	if _, e = os.Lstat(filepath.Join(dir, migrationBackupName)); !os.IsNotExist(e) {
		t.Fatal("confirmed rollback left its own published link", e)
	}
}
