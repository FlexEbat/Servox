package store

import (
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func currentMainOnlyFixture(t *testing.T, established bool) (string, KeyCheck) {
	t.Helper()
	source := newStore(t)
	key := fixtureKey(t)
	if established {
		if e := source.CheckKey(t.Context(), key); e != nil {
			t.Fatal(e)
		}
	}
	if e := source.PutSetting(t.Context(), "retention.jobs_days", []byte("54")); e != nil {
		t.Fatal(e)
	}
	restore := privateStoreDir(t)
	path := filepath.Join(restore, "main.db")
	target, e := openFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = target.Close(); e != nil {
		t.Fatal(e)
	}
	uri := (&url.URL{Scheme: "file", Path: path}).String()
	if e = copyOnline(t.Context(), source.dir, uri); e != nil {
		t.Fatal("main-only synthetic backup failed", e)
	}
	return restore, key
}

func TestMainV2MainOnlyRestoreInitializesOnlyMetrics(t *testing.T) {
	t.Run("BUG-61 current main-only backup is restorable without losing data", func(t *testing.T) {
		dir, key := currentMainOnlyFixture(t, true)
		for _, open := range []func() (*Store, error){
			func() (*Store, error) { return OpenForServe(t.Context(), dir, fixtureKey(t)) },
			func() (*Store, error) { return OpenForServe(t.Context(), dir, nil) },
			func() (*Store, error) { return OpenForAdmin(dir) },
			func() (*Store, error) { return OpenExisting(dir) },
			func() (*Store, error) { return ManagedOpen(dir, true) },
		} {
			s, e := open()
			if s != nil {
				_ = s.Close()
			}
			if s != nil || e == nil {
				t.Fatal("unapproved operation initialized missing metrics")
			}
			if _, e = os.Lstat(filepath.Join(dir, "metrics.db")); !os.IsNotExist(e) {
				t.Fatal("refused operation created metrics")
			}
		}
		guard, e := os.Open(dir) // #nosec G304 -- Exact synthetic restore directory created by this test.
		if e != nil {
			t.Fatal(e)
		}
		if e = unix.Flock(int(guard.Fd()), unix.LOCK_SH|unix.LOCK_NB); e != nil {
			_ = guard.Close()
			t.Fatal(e)
		} // #nosec G115 -- Synthetic directory descriptor fits int.
		if s, e := OpenForServe(t.Context(), dir, key); s != nil || e == nil {
			_ = guard.Close()
			if s != nil {
				_ = s.Close()
			}
			t.Fatal("restore initialized metrics without exclusive lock")
		}
		if e = guard.Close(); e != nil {
			t.Fatal(e)
		}
		orphan := filepath.Join(dir, "metrics.db-wal")
		if e = os.Symlink(filepath.Join(dir, "absent"), orphan); e != nil {
			t.Fatal(e)
		}
		if s, e := OpenForServe(t.Context(), dir, key); s != nil || !errors.Is(e, os.ErrExist) {
			if s != nil {
				_ = s.Close()
			}
			t.Fatal("main-only restore accepted orphan metrics companion", e)
		}
		if info, e := os.Lstat(orphan); e != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatal("restore removed foreign companion", e)
		}
		if e = os.Remove(orphan); e != nil {
			t.Fatal(e)
		} // Test itself owns the synthetic symlink.
		s, e := OpenForServe(t.Context(), dir, key)
		if e != nil {
			t.Fatal("valid main-only backup not restorable", e)
		}
		defer func() { _ = s.Close() }()
		v, found, e := s.GetSetting(t.Context(), "retention.jobs_days")
		if e != nil || !found || string(v) != "54" || s.SchemaVersion() != 2 || s.VerifyKey(t.Context(), key) != nil {
			t.Fatal("restoration changed main data or key")
		}
		version, e := readVersionLimit(s.metrics, 1)
		if e != nil || version != 1 {
			t.Fatal("fresh metrics schema", version, e)
		}
		var rows int
		if e = s.metrics.QueryRow("SELECT count(*) FROM sample_raw").Scan(&rows); e != nil || rows != 0 {
			t.Fatal("metrics restoration manufactured recorded values", e)
		}
		if _, e = os.Stat(filepath.Join(dir, migrationBackupName)); !os.IsNotExist(e) {
			t.Fatal("v2 main-only restore performed an upgrade")
		}
		if e = s.Close(); e != nil {
			t.Fatal(e)
		}
		s, e = OpenExisting(dir)
		if e != nil {
			t.Fatal("restored pair did not reopen", e)
		}
		_ = s.Close()
	})
}

func TestMainV2MainOnlyRestoreRefusesMalformedOrUnverifiedMain(t *testing.T) {
	for _, mode := range []string{"missing master check", "wrong candidate schema", "future main", "corrupt rows", "orphan FK"} {
		t.Run(mode, func(t *testing.T) {
			dir, key := currentMainOnlyFixture(t, mode != "missing master check")
			if mode != "missing master check" {
				db, e := connectFile(filepath.Join(dir, "main.db"))
				if e != nil {
					t.Fatal(e)
				}
				ddl := map[string]string{"wrong candidate schema": "DROP TABLE server_credential_candidate", "future main": "UPDATE meta SET value='3' WHERE key='schema_version'; PRAGMA user_version=3", "corrupt rows": "PRAGMA ignore_check_constraints=ON; INSERT INTO setting VALUES('fixture_invalid','notJSON')", "orphan FK": "PRAGMA foreign_keys=OFF; INSERT INTO server_tag VALUES(321,'fixture')"}[mode]
				if _, e = db.Exec(ddl); e != nil {
					t.Fatal(e)
				}
				if e = db.Close(); e != nil {
					t.Fatal(e)
				}
			}
			s, e := OpenForServe(t.Context(), dir, key)
			if s != nil {
				_ = s.Close()
			}
			if s != nil || e == nil {
				t.Fatal("invalid main backup initialized metrics")
			}
			if _, e = os.Lstat(filepath.Join(dir, "metrics.db")); !os.IsNotExist(e) {
				t.Fatal("unverified source created metrics")
			}
			if _, e = os.Lstat(filepath.Join(dir, migrationBackupName)); !os.IsNotExist(e) {
				t.Fatal("v2 main-only source was migrated")
			}
		})
	}
}

func TestMainV2MainOnlyRestoreSourceIdentityAndReadFault(t *testing.T) {
	dir, key := currentMainOnlyFixture(t, true)
	db, e := connectFile(filepath.Join(dir, "main.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = db.Close() }()
	fault := sql.OpenDB(failConnector{base: db.Driver(), path: filepath.Join(dir, "main.db"), f: &dbFault{operation: "query", match: readCheck, occurrence: 1}})
	defer func() { _ = fault.Close() }()
	if e = verifyEstablishedRestoreKey(t.Context(), fault, key); !errors.Is(e, errFixtureIO) {
		t.Fatal("key check read failure swallowed", e)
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
	hooked := &migrationKeyHook{KeyCheck: key, after: func(int) {
		if !detached {
			if e := os.Rename(dir, moved); e != nil {
				t.Fatal(e)
			}
			detached = true
		}
	}}
	s, e := OpenForServe(t.Context(), dir, hooked)
	if s != nil {
		_ = s.Close()
	}
	if s != nil || e == nil || !detached {
		t.Fatal("main-only restore ignored changed directory identity", e)
	}
	if e = os.Rename(moved, dir); e != nil {
		t.Fatal(e)
	}
	detached = false
	if _, e = os.Lstat(filepath.Join(dir, "metrics.db")); !os.IsNotExist(e) {
		t.Fatal("source identity loss initialized metrics")
	}
}

func TestMainV2MainOnlyRestoreRequiresOwnedNewMetricsInode(t *testing.T) {
	dir := privateStoreDir(t)
	if db, e := createMissingMetrics(filepath.Join(dir, "missing")); db != nil || e == nil {
		t.Fatal("creation at missing parent unexpectedly succeeded", e)
	}
	path := filepath.Join(dir, "metrics.db")
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600) // #nosec G304 -- Exact synthetic metrics path under this test's private directory.
	if e != nil {
		t.Fatal(e)
	}
	info, e := f.Stat()
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	friend := path + "-journal"
	if e = os.WriteFile(friend, []byte("independent fixture companion"), 0600); e != nil {
		t.Fatal(e)
	}
	if db, e := connectOwnedMetrics(path, info); db != nil || !errors.Is(e, os.ErrExist) {
		t.Fatal("new metrics companion was not refused", e)
	}
	if _, e = os.Lstat(friend); e != nil {
		t.Fatal("foreign companion removed", e)
	}
	if e = os.Rename(path, filepath.Join(dir, "retained")); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, []byte("foreign metrics inode"), 0600); e != nil {
		t.Fatal(e)
	}
	if db, e := connectOwnedMetrics(path, info); db != nil || e == nil {
		t.Fatal("foreign metrics replacement accepted", e)
	}
}

func TestMainV2MainOnlyRestoreNeverReplacesExistingMetrics(t *testing.T) {
	for _, mode := range []string{"unversioned fixture", "future version"} {
		t.Run(mode, func(t *testing.T) {
			dir, key := currentMainOnlyFixture(t, true)
			path := filepath.Join(dir, "metrics.db")
			db, e := openFile(path)
			if e != nil {
				t.Fatal(e)
			}
			if mode == "unversioned fixture" {
				_, e = db.Exec("CREATE TABLE retained_fixture(value TEXT); INSERT INTO retained_fixture VALUES('keep')")
			} else {
				_, e = db.Exec("PRAGMA user_version=9")
			}
			if e != nil {
				t.Fatal(e)
			}
			if e = db.Close(); e != nil {
				t.Fatal(e)
			}
			before, e := os.Lstat(path)
			if e != nil {
				t.Fatal(e)
			}
			if s, e := OpenForServe(t.Context(), dir, key); s != nil || e == nil {
				if s != nil {
					_ = s.Close()
				}
				t.Fatal("existing inconsistent metrics accepted for replacement")
			}
			after, e := os.Lstat(path)
			if e != nil || !os.SameFile(before, after) {
				t.Fatal("existing metrics inode replaced", e)
			}
			db, e = connectFile(path)
			if e != nil {
				t.Fatal(e)
			}
			defer func() { _ = db.Close() }()
			if mode == "unversioned fixture" {
				var value string
				if e = db.QueryRow("SELECT value FROM retained_fixture").Scan(&value); e != nil || value != "keep" {
					t.Fatal("existing metrics row changed", e)
				}
			} else {
				var version int
				if e = db.QueryRow("PRAGMA user_version").Scan(&version); e != nil || version != 9 {
					t.Fatal("future metrics marker changed", e)
				}
			}
		})
	}
}
