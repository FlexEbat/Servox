package store

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestMainV2RejectsUnusableMarkerAndSchema(t *testing.T) {
	for _, ddl := range []string{"PRAGMA user_version=1", metaV1 + "; PRAGMA user_version=1"} {
		db := memDB(t)
		if _, e := db.Exec(ddl); e != nil {
			t.Fatal(e)
		}
		if _, e := readVersionLimit(db, 2); e == nil {
			t.Fatal("accepted missing metadata or version row")
		}
	}
	dir, main, metrics, _ := legacyV1Fixture(t, false)
	defer func() { _ = main.Close(); _ = metrics.Close() }()
	if e := migrate(main, mainV1); e != nil {
		t.Fatal("idempotent historical initializer", e)
	}
	if e := initializeSchema(main, mainV1+mainV2, 2); e == nil {
		t.Fatal("initializer bypassed protected migration")
	}
	if e := checkMigrationCatalog(main, mainV1+mainV2, 2); e == nil {
		t.Fatal("accepted wrong marker")
	}
	if e := checkMigrationCatalog(main, "malformed SQL", 1); e == nil {
		t.Fatal("accepted invalid expected catalog")
	}
	tx, e := main.Begin()
	if e != nil {
		t.Fatal(e)
	}
	if e = writeSchemaVersion(tx, 99); e == nil {
		t.Fatal("accepted unsupported target")
	}
	if e = tx.Rollback(); e != nil {
		t.Fatal(e)
	}
	if _, e = main.Exec("CREATE TABLE additional_fixture(x TEXT)"); e != nil {
		t.Fatal(e)
	}
	if e = checkMigrationCatalog(main, mainV1, 1); e == nil {
		t.Fatal("unsupported catalog accepted")
	}
	uri := (&url.URL{Scheme: "file", Path: filepath.Join(dir, "main.db")}).String()
	if e = verifyMigrationSnapshot(t.Context(), uri, nil); e == nil {
		t.Fatal("invalid snapshot catalog")
	}
	if _, e = main.Exec("DROP TABLE additional_fixture; DELETE FROM meta WHERE key='schema_version'; PRAGMA user_version=0"); e != nil {
		t.Fatal(e)
	}
	if e = initializeSchema(main, mainV1+mainV2, 2); e == nil {
		t.Fatal("v2 fresh initialization accepted populated legacy schema")
	}
	if e = main.Close(); e != nil {
		t.Fatal(e)
	}
	if e = metrics.Close(); e != nil {
		t.Fatal(e)
	}
	if s, e := OpenForAdmin(dir); s != nil || e == nil {
		t.Fatal("admin initialized legacy source")
	}
}

func TestMainV2IntegrityAndMasterRefusals(t *testing.T) {
	for _, tc := range []struct{ name, sql, reason string }{
		{"check constraint", "PRAGMA ignore_check_constraints=ON; INSERT INTO setting VALUES('fixture_invalid','notJSON')", "integrity"},
		{"foreign key", "PRAGMA foreign_keys=OFF; INSERT INTO server_tag VALUES(321,'fixture')", "foreign key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, main, metrics, key := legacyV1Fixture(t, true)
			if _, e := main.Exec(tc.sql); e != nil {
				t.Fatal(e)
			}
			uri := (&url.URL{Scheme: "file", Path: filepath.Join(dir, "main.db")}).String()
			if e := verifyMigrationSnapshot(t.Context(), uri, key); e == nil || !strings.Contains(e.Error(), tc.reason) {
				t.Fatal("invalid snapshot not rejected", e)
			}
			if e := main.Close(); e != nil {
				t.Fatal(e)
			}
			if e := metrics.Close(); e != nil {
				t.Fatal(e)
			}
			if s, e := OpenForServe(t.Context(), dir, key); s != nil || e == nil || !strings.Contains(e.Error(), tc.reason) {
				t.Fatal("invalid source not rejected", e)
			}
			if _, e := os.Lstat(filepath.Join(dir, migrationBackupName)); !os.IsNotExist(e) {
				t.Fatal("invalid source published")
			}
		})
	}
	dir, main, metrics, key := legacyV1Fixture(t, false)
	if _, e := main.Exec("INSERT INTO meta VALUES('recovery_hmac','synthetic protected marker')"); e != nil {
		t.Fatal(e)
	}
	if e := verifyV1MigrationKey(t.Context(), main, key); !errors.Is(e, ErrWrongKey) {
		t.Fatal("missing verifier accepted protected rows", e)
	}
	f := &dbFault{operation: "query", match: "SELECT EXISTS(SELECT 1 FROM (", occurrence: 1}
	fault := sql.OpenDB(failConnector{base: main.Driver(), path: filepath.Join(dir, "main.db"), f: f})
	if e := verifyV1MigrationKey(t.Context(), fault, key); !errors.Is(e, errFixtureIO) {
		t.Fatal("protected lookup failure swallowed", e)
	}
	_ = fault.Close()
	if e := main.Close(); e != nil {
		t.Fatal(e)
	}
	if e := metrics.Close(); e != nil {
		t.Fatal(e)
	}
	if s, e := OpenForServe(t.Context(), dir, key); s != nil || !errors.Is(e, ErrWrongKey) {
		t.Fatal("unverified source migrated", e)
	}
}

func TestMainV2KnownLegacyVerifierAndFaults(t *testing.T) {
	dir, main, metrics, key := legacyV1Fixture(t, true)
	defer func() { _ = main.Close(); _ = metrics.Close() }()
	if _, e := main.Exec("DELETE FROM meta WHERE key='schema_version'; PRAGMA user_version=0"); e != nil {
		t.Fatal(e)
	}
	existing, e := catalog(main)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyLegacyMigrationKey(t.Context(), main, existing, key); e != nil {
		t.Fatal("known protected legacy verifier rejected", e)
	}
	if e = verifyLegacyMigrationKey(t.Context(), main, existing, nil); !errors.Is(e, ErrWrongKey) {
		t.Fatal("absent key accepted", e)
	}
	f := &dbFault{operation: "query", match: readCheck, occurrence: 1}
	fault := sql.OpenDB(failConnector{base: main.Driver(), path: filepath.Join(dir, "main.db"), f: f})
	if e = verifyLegacyMigrationKey(t.Context(), fault, existing, key); !errors.Is(e, errFixtureIO) {
		t.Fatal("legacy verifier read failure swallowed", e)
	}
	_ = fault.Close()
	if _, e = main.Exec("DELETE FROM meta WHERE key='master_key_check'"); e != nil {
		t.Fatal(e)
	}
	f = &dbFault{operation: "query", match: "SELECT EXISTS(SELECT 1 FROM meta", occurrence: 1}
	fault = sql.OpenDB(failConnector{base: main.Driver(), path: filepath.Join(dir, "main.db"), f: f})
	if e = verifyLegacyMigrationKey(t.Context(), fault, existing, key); !errors.Is(e, errFixtureIO) {
		t.Fatal("legacy protected lookup failure swallowed", e)
	}
	_ = fault.Close()
}

func TestMainV2StoragePathAndBackupIdentityGuards(t *testing.T) {
	dir := privateStoreDir(t)
	if _, e := regularDatabase("invalid\x00location"); e == nil {
		t.Fatal("invalid path accepted")
	}
	if e := copyOnline(t.Context(), dir, "file:unused-synthetic-target"); e == nil {
		t.Fatal("missing backup source accepted")
	}
	path := filepath.Join(dir, "main.db")
	if e := os.WriteFile(path, []byte("old"), 0600); e != nil {
		t.Fatal(e)
	}
	before, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(path, filepath.Join(dir, "old")); e != nil {
		t.Fatal(e)
	}
	if _, e = inspectStorageFile(dir, "main.db", 2, before); e == nil {
		t.Fatal("lost prior inode accepted")
	}
	if e = os.Mkdir(path, 0700); e != nil {
		t.Fatal(e)
	}
	if e = copyOnline(t.Context(), dir, "file:unused-synthetic-target"); e == nil {
		t.Fatal("directory backup source accepted")
	}
	s := newStore(t)
	anchor, e := s.checkedDir()
	if e != nil {
		t.Fatal(e)
	}
	if e = s.checkMigrationSource(anchor, before); e == nil {
		t.Fatal("wrong source inode accepted")
	}
	if e = s.checkMigrationSource(dir, before); e == nil {
		t.Fatal("directory in database position accepted")
	}
	// All publication tests use a private standalone scratch inode, never a live database.
	for _, replace := range []bool{false, true} {
		f, e := os.CreateTemp(dir, "migration-snapshot-")
		if e != nil {
			t.Fatal(e)
		}
		name := f.Name()
		other := name + ".owned"
		dest := name + ".finished"
		verify := func(context.Context, string, bool) error {
			if e := os.Rename(name, other); e != nil {
				return e
			}
			if replace {
				return os.WriteFile(name, []byte("foreign"), 0600)
			}
			return nil
		}
		if snap, e := publishSnapshotAt(t.Context(), dir, f, "fixture", dest, verify); e == nil || snap.path != "" {
			t.Fatal("lost/replaced temp published")
		}
		_ = f.Close()
		if _, e = os.Lstat(dest); !os.IsNotExist(e) {
			t.Fatal("foreign temp published")
		}
	}
	if e = s.guard.Close(); e != nil {
		t.Fatal(e)
	}
	if e = s.upgradeMainV2(t.Context(), nil); e == nil {
		t.Fatal("lost directory descriptor accepted")
	}
	if e = s.checkMigrationSource(anchor, before); e == nil {
		t.Fatal("lost directory during migration accepted")
	}
}

type migrationKeyHook struct {
	KeyCheck
	reads int
	after func(int)
}

func (k *migrationKeyHook) ReadCheck(value string) (string, bool) {
	out, ok := k.KeyCheck.ReadCheck(value)
	k.reads++
	k.after(k.reads)
	return out, ok
}

func TestMainV2DirectoryIdentityBeforeAndAfterBackup(t *testing.T) {
	for _, step := range []int{1, 2, 3} {
		t.Run(strconv.Itoa(step), func(t *testing.T) {
			dir, main, metrics, key := legacyV1Fixture(t, true)
			if e := main.Close(); e != nil {
				t.Fatal(e)
			}
			if e := metrics.Close(); e != nil {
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
			hooked := &migrationKeyHook{KeyCheck: key, after: func(n int) {
				if n == step {
					if e := os.Rename(dir, moved); e != nil {
						t.Fatal(e)
					}
					detached = true
				}
			}}
			if s, e := OpenForServe(t.Context(), dir, hooked); s != nil || e == nil || !detached {
				t.Fatal("migration ignored directory replacement", e)
			}
			if e := os.Rename(moved, dir); e != nil {
				t.Fatal(e)
			}
			detached = false
			s, e := OpenExisting(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer func() { _ = s.Close() }()
			if s.SchemaVersion() != 1 || s.VerifyKey(t.Context(), key) != nil {
				t.Fatal("directory loss modified original")
			}
			if _, e = os.Lstat(filepath.Join(dir, migrationBackupName)); !os.IsNotExist(e) {
				t.Fatal("confirmed rollback left backup", e)
			}
		})
	}
}

func TestMainV2CommitVerificationFailureKeepsRecovery(t *testing.T) {
	for _, query := range []string{"SELECT type,name,sql", "PRAGMA integrity_check"} {
		t.Run(query, func(t *testing.T) {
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
			db, e := connectFileMode(filepath.Join(anchor, "main.db"), true)
			if e != nil {
				t.Fatal(e)
			}
			defer func() { _ = db.Close() }()
			actual := s.main
			defer func() { s.main = actual }()
			f := &dbFault{operation: "query", match: query, occurrence: 1}
			fault := sql.OpenDB(failConnector{base: actual.Driver(), path: migrationDSN(anchor), f: f})
			defer func() { _ = fault.Close() }()
			s.main = fault
			e = s.upgradeMainV2Transaction(t.Context(), key, db, anchor, info)
			if !errors.Is(e, errFixtureIO) || !strings.Contains(e.Error(), migrationBackupName) {
				t.Fatal("postcommit failure missing recovery receipt", e)
			}
			n, e := readVersionLimit(actual, 2)
			if e != nil || n != 2 {
				t.Fatal("actual commit not demonstrated", n, e)
			}
			uri := (&url.URL{Scheme: "file", Path: filepath.Join(dir, migrationBackupName)}).String()
			if e = verifyMigrationSnapshot(t.Context(), uri, key); e != nil {
				t.Fatal("postcommit error lost verified backup", e)
			}
		})
	}
}

func TestMainV2AdminRecoveryAndTamperedMetrics(t *testing.T) {
	for _, mode := range []string{"missing metrics", "metrics unversioned", "unsupported metrics", "fresh main blocked"} {
		t.Run(mode, func(t *testing.T) {
			dir := privateStoreDir(t)
			if mode == "fresh main blocked" {
				guard, e := os.Open(dir) // #nosec G304 -- The directory is created privately by this synthetic test.
				if e != nil {
					t.Fatal(e)
				}
				defer func() { _ = guard.Close() }()
				if e = unix.Flock(int(guard.Fd()), unix.LOCK_SH|unix.LOCK_NB); e != nil {
					t.Fatal(e)
				} // #nosec G115 -- Synthetic directory descriptor fits int.
				if s, e := OpenForAdmin(dir); s != nil || e == nil {
					t.Fatal("initialized while another process holds shared directory")
				}
				if _, e = os.Stat(filepath.Join(dir, "main.db")); !os.IsNotExist(e) {
					t.Fatal("lock refusal created main")
				}
				return
			}
			main, e := openFile(filepath.Join(dir, "main.db"))
			if e != nil {
				t.Fatal(e)
			}
			if e = migrate(main, mainV1); e != nil {
				t.Fatal(e)
			}
			if e = main.Close(); e != nil {
				t.Fatal(e)
			}
			if mode != "missing metrics" {
				db, e := openFile(filepath.Join(dir, "metrics.db"))
				if e != nil {
					t.Fatal(e)
				}
				if mode == "unsupported metrics" {
					if _, e = db.Exec("CREATE TABLE fixture(x TEXT)"); e != nil {
						t.Fatal(e)
					}
				}
				if e = db.Close(); e != nil {
					t.Fatal(e)
				}
			}
			if s, e := OpenForServe(t.Context(), dir, nil); s != nil || e == nil {
				t.Fatal("inconsistent pair accepted")
			}
			if _, e = os.Stat(filepath.Join(dir, migrationBackupName)); !os.IsNotExist(e) {
				t.Fatal("inconsistent pair backed up")
			}
		})
	}
	// Recover an interrupted fresh installation with an empty main plus valid metrics.
	dir := privateStoreDir(t)
	db, e := openFile(filepath.Join(dir, "main.db"))
	if e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	db, e = openFile(filepath.Join(dir, "metrics.db"))
	if e != nil {
		t.Fatal(e)
	}
	if e = migrate(db, metricsV1); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	s, e := OpenForAdmin(dir)
	if e != nil || s.SchemaVersion() != 2 {
		t.Fatal("valid interrupted initialization not recoverable", e)
	}
	defer func() { _ = s.Close() }()
}

func TestMainV2InitializationFailureBoundaries(t *testing.T) {
	root := privateStoreDir(t)
	missing := filepath.Join(root, "not-created")
	dormant := storageFile{name: "metrics.db", version: 1}
	main := storageFile{name: "main.db"}
	if e := initializeStorage(t.Context(), missing, &main, &dormant, openServing, nil); e == nil {
		t.Fatal("main creation refused missing parent without error")
	}
	closed := memDB(t)
	if e := closed.Close(); e != nil {
		t.Fatal(e)
	}
	main.db = closed
	if e := initializeStorage(t.Context(), root, &main, &dormant, openServing, nil); e == nil {
		t.Fatal("unreadable main initialized")
	}
	main.db = memDB(t)
	metrics := storageFile{name: "metrics.db"}
	if e := initializeStorage(t.Context(), missing, &main, &metrics, openServing, nil); e == nil {
		t.Fatal("metrics creation failure not propagated")
	}
	metrics.db = memDB(t)
	if e := initializeStorage(t.Context(), root, &main, &metrics, openServing, nil); e == nil {
		t.Fatal("unavailable metrics WAL undisclosed")
	}
	if e := initializeStorage(t.Context(), root, &main, &dormant, openServing, nil); e == nil {
		t.Fatal("unavailable main WAL undisclosed")
	}
	if e := configureStorage(closed, nil, openRekey, false); e == nil {
		t.Fatal("storage configuration skipped failed main WAL")
	}
	_, db, metric, _ := legacyV1Fixture(t, false)
	defer func() { _ = db.Close(); _ = metric.Close() }()
	if e := configureStorage(db, closed, openServing, false); e == nil {
		t.Fatal("storage configuration skipped failed metrics WAL")
	}
	if e := os.Mkdir(filepath.Join(root, "main.db"), 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := openFile(filepath.Join(root, "main.db")); e == nil {
		t.Fatal("direct database initializer accepted directory")
	}
	if _, e := db.Exec("DELETE FROM meta WHERE key='schema_version'; PRAGMA user_version=0; CREATE TABLE foreign_fixture(x TEXT)"); e != nil {
		t.Fatal(e)
	}
	if e := migrate(db, mainV1); e == nil {
		t.Fatal("historical initializer accepted unsupported schema")
	}
}

func TestMainV2UpgradeRequiresRegularSource(t *testing.T) {
	dir := privateStoreDir(t)
	guard, e := os.Open(dir) // #nosec G304 -- The directory is created privately by this synthetic test.
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = guard.Close() }()
	s := &Store{dir: dir, guard: guard}
	if e = s.upgradeMainV2(t.Context(), nil); e == nil {
		t.Fatal("missing source accepted")
	}
	if e = os.Mkdir(filepath.Join(dir, "main.db"), 0700); e != nil {
		t.Fatal(e)
	}
	if e = s.upgradeMainV2(t.Context(), nil); e == nil {
		t.Fatal("nonregular source accepted")
	}
}

func TestMainV2StartupPropagatesJournalLockFailure(t *testing.T) {
	dir, main, metrics, key := legacyV1Fixture(t, true)
	if e := metrics.Close(); e != nil {
		t.Fatal(e)
	}
	var mode string
	if e := main.QueryRow("PRAGMA journal_mode=DELETE").Scan(&mode); e != nil || mode != "delete" {
		t.Fatal("fixture did not enter rollback journal", mode, e)
	}
	tx, e := main.Begin()
	if e != nil {
		t.Fatal(e)
	}
	var version string
	if e = tx.QueryRow("SELECT value FROM meta WHERE key='schema_version'").Scan(&version); e != nil || version != "1" {
		t.Fatal("fixture reader missing", e)
	}
	defer func() { _ = tx.Rollback(); _ = main.Close() }()
	if s, e := OpenForAdmin(dir); s != nil || e == nil {
		if s != nil {
			_ = s.Close()
		}
		t.Fatal("startup ignored failed WAL transition")
	}
	if e = tx.Rollback(); e != nil {
		t.Fatal(e)
	}
	if e = main.Close(); e != nil {
		t.Fatal(e)
	}
	s, e := OpenExisting(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = s.Close() }()
	if s.SchemaVersion() != 1 || s.VerifyKey(t.Context(), key) != nil {
		t.Fatal("failed journal configuration changed original schema or check")
	}
}
