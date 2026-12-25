package store

import (
	"bytes"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
	"modernc.org/sqlite"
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
	if db, _, e := createMissingMetrics(t.Context(), filepath.Join(dir, "missing"), func() error { return nil }); db != nil || e == nil {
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
	if db, e := newGuardedMetricsDB(path, info, false); db != nil || !errors.Is(e, os.ErrExist) {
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
	if db, e := newGuardedMetricsDB(path, info, false); db != nil || e == nil {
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

func TestMainV2LazyMetricsOpenCannotWriteForeignSymlink(t *testing.T) {
	for _, pooled := range []bool{false, true} {
		t.Run("BUG-62 "+map[bool]string{false: "first lazy open", true: "pooled reconnect"}[pooled], func(t *testing.T) {
			dir := privateStoreDir(t)
			foreign := filepath.Join(t.TempDir(), "foreign.db")
			if e := os.WriteFile(foreign, []byte{}, 0600); e != nil {
				t.Fatal(e)
			}
			live, pub, e := createMissingMetrics(t.Context(), dir, func() error { return nil })
			if e != nil {
				t.Fatal(e)
			}
			if !pooled {
				if e = live.Close(); e != nil {
					t.Fatal(e)
				}
				live, e = newGuardedMetricsDB(pub.path, pub.identity, false)
				if e != nil {
					t.Fatal(e)
				}
			}
			defer func() { _ = live.Close() }()
			if e = os.Rename(pub.path, filepath.Join(dir, "retained")); e != nil {
				t.Fatal(e)
			}
			if e = os.Symlink(foreign, pub.path); e != nil {
				t.Fatal(e)
			}
			if e = migrate(live, metricsV1); e == nil {
				t.Fatal("guarded open followed a replacement symlink")
			}
			if info, e := os.Stat(foreign); e != nil || info.Size() != 0 {
				t.Fatal("foreign inode modified", e)
			}
			if pub.receipt() != pub.staging || pub.discard() {
				t.Fatal("verified stage not retained or foreign replacement claimed")
			}
			if e = verifyEmptyMetrics(t.Context(), pub.staging, pub.identity); e != nil {
				t.Fatal("verified staging image not intact", e)
			}
		})
	}
}

func TestMainV2MetricsStagePublicationCollisionAndRetry(t *testing.T) {
	t.Run("BUG-62 only an owned complete staged image may be published", func(t *testing.T) {
		dir := privateStoreDir(t)
		dest := filepath.Join(dir, "metrics.db")
		foreign := filepath.Join(t.TempDir(), "foreign.db")
		data := []byte("independent foreign bytes")
		if e := os.WriteFile(foreign, data, 0600); e != nil {
			t.Fatal(e)
		}
		f, id, e := stageEmptyMetrics(t.Context(), dir)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = f.Close() }()
		if _, e = os.Lstat(dest); !os.IsNotExist(e) {
			t.Fatal("canonical name created before publication")
		}
		if e = verifyEmptyMetrics(t.Context(), f.Name(), id); e != nil {
			t.Fatal(e)
		}
		if e = os.Symlink(foreign, dest); e != nil {
			t.Fatal(e)
		}
		if snap, e := publishMetricsStage(t.Context(), dir, dest, f, id); !errors.Is(e, os.ErrExist) || snap.identity != nil {
			t.Fatal("publish overwrote foreign symlink", e)
		}
		got, e := os.ReadFile(foreign) // #nosec G304 -- Exact synthetic fixture path.
		if e != nil || !bytes.Equal(got, data) {
			t.Fatal("foreign target modified", e)
		}
		if e = os.Remove(dest); e != nil {
			t.Fatal(e)
		} // Test owns its synthetic symlink.
		if e = os.Rename(f.Name(), f.Name()+".retained"); e != nil {
			t.Fatal(e)
		}
		if e = os.Symlink(foreign, f.Name()); e != nil {
			t.Fatal(e)
		}
		if snap, e := publishMetricsStage(t.Context(), dir, dest, f, id); e == nil || snap.identity != nil {
			t.Fatal("stage replacement accepted", e)
		}
		if _, e = os.Lstat(dest); !os.IsNotExist(e) {
			t.Fatal("invalid stage published")
		}
		// Retry creates a different private stage without touching the old name.
		db, snap, e := createMissingMetrics(t.Context(), dir, func() error { return nil })
		if e != nil {
			t.Fatal("safe retry failed", e)
		}
		defer func() { _ = db.Close() }()
		if e = snap.finalize(); e != nil {
			t.Fatal(e)
		}
		if _, e = os.Lstat(snap.staging); !os.IsNotExist(e) {
			t.Fatal("successful publication leaked stage")
		}
		if got, e = os.ReadFile(foreign); e != nil || !bytes.Equal(got, data) { // #nosec G304 -- Exact synthetic fixture path.
			t.Fatal("retry changed foreign data", e)
		}
	})
}

func TestMainV2MetricsPublicationFaultKeepsVerifiedStage(t *testing.T) {
	for _, step := range []int{1, 2, 3} {
		t.Run("BUG-62 "+map[int]string{1: "before publication", 2: "before physical open", 3: "after physical open"}[step], func(t *testing.T) {
			dir := privateStoreDir(t)
			dest := filepath.Join(dir, "metrics.db")
			foreign := filepath.Join(t.TempDir(), "foreign.db")
			if e := os.WriteFile(foreign, nil, 0600); e != nil {
				t.Fatal(e)
			}
			calls := 0
			db, snap, e := createMissingMetrics(t.Context(), dir, func() error {
				calls++
				if calls != step {
					return nil
				}
				if step == 1 {
					return errFixtureIO
				}
				if e := os.Remove(dest); e != nil {
					return e
				}
				return os.Symlink(foreign, dest)
			})
			if db != nil {
				_ = db.Close()
			}
			if db != nil || e == nil {
				t.Fatal("faulty publication reported success", e)
			}
			if step == 1 {
				if _, e = os.Lstat(dest); !os.IsNotExist(e) {
					t.Fatal("prepublication failure created canonical file")
				}
				names, e := os.ReadDir(dir)
				if e != nil || len(names) != 0 {
					t.Fatal("private failed stage not cleaned", e)
				}
				return
			}
			if snap.identity == nil || snap.receipt() != snap.staging || snap.discard() {
				t.Fatal("foreign canonical replacement claimed or stage lost")
			}
			if e = verifyEmptyMetrics(t.Context(), snap.staging, snap.identity); e != nil {
				t.Fatal("retained complete staged snapshot invalid", e)
			}
			info, e := os.Lstat(dest)
			if e != nil || info.Mode()&os.ModeSymlink == 0 {
				t.Fatal("foreign symlink removed", e)
			}
			if info, e = os.Stat(foreign); e != nil || info.Size() != 0 {
				t.Fatal("foreign inode modified", e)
			}
		})
	}
}

func TestMainV2MetricsPhysicalOpenAndWALReconnect(t *testing.T) {
	t.Run("BUG-62 native SQLite guarded connection retains WAL semantics", func(t *testing.T) {
		dir := privateStoreDir(t)
		db, snap, e := createMissingMetrics(t.Context(), dir, func() error { return nil })
		if e != nil {
			t.Fatal(e)
		}
		if e = snap.finalize(); e != nil {
			t.Fatal(e)
		}
		var mode string
		if e = db.QueryRow("PRAGMA journal_mode").Scan(&mode); e != nil || mode != "wal" {
			t.Fatal("restored metrics WAL unavailable", mode, e)
		}
		if _, e = db.Exec("INSERT INTO metric_def(name,is_core) VALUES('fixture',1)"); e != nil {
			t.Fatal(e)
		}
		db.SetMaxIdleConns(0) // Force actual new native physical connection.
		var value string
		if e = db.QueryRow("SELECT name FROM metric_def").Scan(&value); e != nil || value != "fixture" {
			t.Fatal("guarded reconnect lost metrics", e)
		}
		if e = db.Close(); e != nil {
			t.Fatal(e)
		}
		standard, e := connectFile(snap.path)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = standard.Close() }()
		if e = standard.QueryRow("SELECT name FROM metric_def").Scan(&value); e != nil || value != "fixture" {
			t.Fatal("normal SQLite connector cannot reopen restored WAL metrics", e)
		}
	})
	t.Run("BUG-62 held descriptor and actual resolved path guard", func(t *testing.T) {
		dir := privateStoreDir(t)
		f, id, e := stageEmptyMetrics(t.Context(), dir)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = f.Close() }()
		db, e := newGuardedMetricsDB(f.Name(), id, false)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = db.Close() }()
		// Exercise the post-open database_list guard through the real native
		// driver with an intentionally mismatched expected pathname.
		base, e := sqlite.NewConnector(databaseDSN(f.Name(), false))
		if e != nil {
			t.Fatal(e)
		}
		c := metricsConnector{path: f.Name(), physical: filepath.Join(dir, "unrelated"), identity: id, drv: base.Driver()}
		if conn, e := c.connectFD(t.Context(), f); conn != nil || e == nil {
			if conn != nil {
				_ = conn.Close()
			}
			t.Fatal("wrong actual SQLite pathname accepted", e)
		}
		held, e := os.OpenFile(f.Name(), unix.O_PATH|unix.O_NOFOLLOW, 0) // #nosec G304 -- Exact private synthetic stage.
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = held.Close() }()
		actual := filepath.Join(dir, filepath.Base(f.Name()))
		foreign := filepath.Join(t.TempDir(), "foreign.db")
		if e = os.WriteFile(foreign, nil, 0600); e != nil {
			t.Fatal(e)
		}
		if e = os.Rename(f.Name(), f.Name()+".owned"); e != nil {
			t.Fatal(e)
		}
		if e = os.Symlink(foreign, f.Name()); e != nil {
			t.Fatal(e)
		}
		c.physical = actual
		if conn, e := c.connectFD(t.Context(), held); conn != nil || e == nil {
			if conn != nil {
				_ = conn.Close()
			}
			t.Fatal("held fd open ignored canonical replacement", e)
		}
		// Independent negative control for the native driver: the held nofollow
		// descriptor resolves the renamed owned inode, not the new symlink.
		fdPath := "/proc/self/fd/" + strconv.FormatUint(uint64(held.Fd()), 10)
		probe, e := sql.Open("sqlite", databaseDSN(fdPath, false))
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = probe.Close() }()
		var sequence int
		var database, resolved string
		if e = probe.QueryRow("PRAGMA database_list").Scan(&sequence, &database, &resolved); e != nil || database != "main" || resolved != actual+".owned" {
			t.Fatal("native SQLite did not retain the owned descriptor path", resolved, e)
		}
		if info, e := os.Stat(foreign); e != nil || info.Size() != 0 {
			t.Fatal("foreign inode modified", e)
		}
	})
}

func TestMainV2MetricsReconnectRefusesUnsafeCompanions(t *testing.T) {
	dir := privateStoreDir(t)
	db, pub, e := createMissingMetrics(t.Context(), dir, func() error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	if e = pub.finalize(); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		t.Run(suffix, func(t *testing.T) {
			lazy, e := newGuardedMetricsDB(pub.path, pub.identity, false)
			if e != nil {
				t.Fatal(e)
			}
			defer func() { _ = lazy.Close() }()
			foreign := filepath.Join(t.TempDir(), "foreign.db")
			if e = os.WriteFile(foreign, []byte("independent foreign fixture"), 0600); e != nil {
				t.Fatal(e)
			}
			companion := pub.path + suffix
			if e = os.Symlink(foreign, companion); e != nil {
				t.Fatal(e)
			}
			if e = enableWAL(lazy); e == nil {
				t.Fatal("guarded reconnect followed foreign companion")
			}
			if info, e := os.Lstat(companion); e != nil || info.Mode()&os.ModeSymlink == 0 {
				t.Fatal("foreign companion removed", e)
			}
			got, e := os.ReadFile(foreign) // #nosec G304 -- Exact synthetic fixture path.
			if e != nil || string(got) != "independent foreign fixture" {
				t.Fatal("foreign companion target modified", e)
			}
			if e = os.Remove(companion); e != nil {
				t.Fatal(e)
			} // Test owns its synthetic symlink.
		})
	}
}
