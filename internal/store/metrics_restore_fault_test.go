package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"modernc.org/sqlite"
)

func TestMetricsImageConstructionFaults(t *testing.T) {
	ctx := t.Context()
	closed := memDB(t)
	_ = closed.Close()
	if _, e := buildEmptyMetricsImage(ctx, closed); e == nil {
		t.Fatal("closed initializer accepted")
	}
	wrong := memDB(t)
	if _, e := wrong.Exec(metaV1); e != nil {
		t.Fatal(e)
	}
	if _, e := wrong.Exec("INSERT INTO meta VALUES('schema_version','1'); PRAGMA user_version=1"); e != nil {
		t.Fatal(e)
	}
	if _, e := buildEmptyMetricsImage(ctx, wrong); e == nil {
		t.Fatal("wrong in-memory catalog serialized")
	}
	invalid := memDB(t)
	if e := initializeSchemaBody(invalid, metricsV1, 1); e != nil {
		t.Fatal(e)
	}
	if _, e := invalid.Exec("PRAGMA ignore_check_constraints=ON; INSERT INTO metric_def(name,is_core) VALUES('fixture',9); PRAGMA ignore_check_constraints=OFF"); e != nil {
		t.Fatal(e)
	}
	if _, e := buildEmptyMetricsImage(ctx, invalid); e == nil {
		t.Fatal("corrupt memory image accepted")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, e := serializeMetricsImage(canceled, invalid); !errors.Is(e, context.Canceled) {
		t.Fatal("canceled serialization not refused", e)
	}
	if f, _, e := stageEmptyMetrics(canceled, privateStoreDir(t)); f != nil || !errors.Is(e, context.Canceled) {
		t.Fatal("canceled image construction created storage", e)
	}
	if f, _, e := stageMetricsImage(canceled, privateStoreDir(t), nil); f != nil || !errors.Is(e, context.Canceled) {
		t.Fatal("canceled staging not refused", e)
	}
}

func TestMetricsStageFaultCleanup(t *testing.T) {
	ctx := t.Context()
	dir := privateStoreDir(t)
	different := memDB(t)
	if _, e := different.Exec("CREATE TABLE fixture(x TEXT)"); e != nil {
		t.Fatal(e)
	}
	image, e := serializeMetricsImage(ctx, different)
	if e != nil {
		t.Fatal(e)
	}
	for _, bytes := range [][]byte{[]byte("not a SQLite database"), image} {
		if f, _, e := stageMetricsImage(ctx, dir, bytes); f != nil || e == nil {
			if f != nil {
				_ = f.Close()
			}
			t.Fatal("invalid stage admitted", e)
		}
		files, e := os.ReadDir(dir)
		if e != nil || len(files) != 0 {
			t.Fatal("invalid own stage left artifacts", e)
		}
	}
	memory := memDB(t)
	if e := initializeSchemaBody(memory, metricsV1, 1); e != nil {
		t.Fatal(e)
	}
	if e := configureMetricsStage(ctx, memory); e == nil {
		t.Fatal("memory database incorrectly accepted WAL configuration")
	}
	image, e = emptyMetricsImage(ctx)
	if e != nil {
		t.Fatal(e)
	}
	f, e := os.CreateTemp(dir, "closed-")
	if e != nil {
		t.Fatal(e)
	}
	info, e := f.Stat()
	if e != nil {
		t.Fatal(e)
	}
	_ = f.Close()
	if e = prepareMetricsStage(ctx, f, info, image); e == nil {
		t.Fatal("write to closed descriptor accepted")
	}
	f, e = os.CreateTemp(dir, "swapped-")
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = f.Close() }()
	info, e = f.Stat()
	if e != nil {
		t.Fatal(e)
	}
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
	if e = prepareMetricsStage(ctx, f, info, image); e == nil {
		t.Fatal("replaced staging name allowed SQLite write")
	}
	if e = finishMetricsStage(ctx, f, info); e == nil {
		t.Fatal("replaced staged path synchronized as valid")
	}
	if info, e = os.Stat(foreign); e != nil || info.Size() != 0 {
		t.Fatal("foreign inode changed", e)
	}
}

func TestMetricsVerificationUsesExactEmptyCatalog(t *testing.T) {
	ctx := t.Context()
	f, id, e := stageEmptyMetrics(ctx, privateStoreDir(t))
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = f.Close() }()
	db, e := openGuardedMetrics(ctx, f.Name(), id, false)
	if e != nil {
		t.Fatal(e)
	}
	// Real count-query I/O failure: same SQLite fixture, parameter-free fault.
	fault := sql.OpenDB(failConnector{base: db.Driver(), path: f.Name(), f: &dbFault{operation: "query", match: "SELECT (SELECT count(*) FROM metric_def)", occurrence: 1}})
	if e = checkEmptyMetricsDB(ctx, fault); !errors.Is(e, errFixtureIO) {
		t.Fatal("metrics count query failure swallowed", e)
	}
	_ = fault.Close()
	if _, e = db.Exec("INSERT INTO metric_def(name,is_core) VALUES('fixture',1)"); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	if e = verifyEmptyMetrics(ctx, f.Name(), id); e == nil {
		t.Fatal("nonempty metrics image accepted")
	}
	native, e := connectFile(f.Name())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = native.Exec("PRAGMA ignore_check_constraints=ON; UPDATE metric_def SET is_core=9"); e != nil {
		t.Fatal(e)
	}
	if e = native.Close(); e != nil {
		t.Fatal(e)
	}
	if e = verifyEmptyMetrics(ctx, f.Name(), id); e == nil {
		t.Fatal("corrupt metrics image accepted")
	}
	orphan := memDB(t)
	if e = initializeSchemaBody(orphan, metricsV1, 1); e != nil {
		t.Fatal(e)
	}
	if _, e = orphan.Exec("PRAGMA foreign_keys=OFF; INSERT INTO sample_raw(server_id,metric_id,ts,value) VALUES(1,99,1,1)"); e != nil {
		t.Fatal(e)
	}
	if e = checkEmptyMetricsDB(ctx, orphan); e == nil {
		t.Fatal("orphan metrics FK accepted")
	}
	if e = verifyEmptyMetrics(ctx, f.Name()+".missing", id); e == nil {
		t.Fatal("missing metrics image accepted")
	}
}

type metricsFaultQuery struct{ err error }

func (q metricsFaultQuery) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	if q.err != nil {
		return nil, q.err
	}
	return metricsFaultRows{}, nil
}

type metricsFaultRows struct{}

func (metricsFaultRows) Columns() []string         { return []string{"seq", "name", "file"} }
func (metricsFaultRows) Close() error              { return nil }
func (metricsFaultRows) Next([]driver.Value) error { return errFixtureIO }
func TestMetricsConnectorFaultBoundaries(t *testing.T) {
	ctx := t.Context()
	dir := privateStoreDir(t)
	f, id, e := stageEmptyMetrics(ctx, dir)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = f.Close() }()
	base, e := sqlite.NewConnector(databaseDSN(f.Name(), false))
	if e != nil {
		t.Fatal(e)
	}
	c := metricsConnector{path: f.Name(), physical: f.Name(), identity: id, drv: base.Driver()}
	if c.Driver() == nil {
		t.Fatal("missing underlying driver")
	}
	if e = c.checkConnection(ctx, metricsFaultQuery{err: errFixtureIO}); !errors.Is(e, errFixtureIO) {
		t.Fatal("database_list query failure ignored", e)
	}
	if e = c.checkConnection(ctx, metricsFaultQuery{}); !errors.Is(e, errFixtureIO) {
		t.Fatal("database_list row failure ignored", e)
	}
	// Actual native connector checks and forwards the pinned driver methods.
	raw, e := c.connectFD(ctx, f)
	if e != nil {
		t.Fatal(e)
	}
	if raw.(*guardedMetricsConn).Unwrap() == nil {
		t.Fatal("native driver wrapper lost physical connection")
	}
	_ = raw.Close()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if raw, e = c.connectFD(canceled, f); raw != nil || !errors.Is(e, context.Canceled) {
		t.Fatal("canceled physical open succeeded", e)
	}
	if db, e := openGuardedMetrics(canceled, f.Name(), id, false); db != nil || !errors.Is(e, context.Canceled) {
		t.Fatal("eager canceled open accepted", e)
	}
	closed, e := os.OpenFile(f.Name(), unix.O_PATH|unix.O_NOFOLLOW, 0)
	if e != nil {
		t.Fatal(e)
	} // #nosec G304 -- Exact private synthetic stage.
	_ = closed.Close()
	if raw, e = c.connectFD(ctx, closed); raw != nil || e == nil {
		t.Fatal("closed descriptor accepted", e)
	}
	if e = os.Rename(f.Name(), f.Name()+".retained"); e != nil {
		t.Fatal(e)
	}
	if raw, e = c.Connect(ctx); raw != nil || e == nil {
		t.Fatal("missing canonical opened", e)
	}
	// A long but valid private filename has impossible companion paths.
	long := filepath.Join(dir, strings.Repeat("q", 253))
	if e = os.WriteFile(long, nil, 0600); e != nil {
		t.Fatal(e)
	}
	li, e := os.Stat(long)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyMetricsRuntimeFamily(long, li); e == nil {
		t.Fatal("companion path OS error ignored")
	}
}

func TestMetricsPublicationRefusesFaultyStageAndPreservesOwnedReceipt(t *testing.T) {
	ctx := t.Context()
	dir := privateStoreDir(t)
	dest := filepath.Join(dir, "metrics.db")
	f, id, e := stageEmptyMetrics(ctx, dir)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = f.Close() }()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if snap, e := publishMetricsStage(canceled, dir, dest, f, id); snap.identity != nil || !errors.Is(e, context.Canceled) {
		t.Fatal("canceled publish created canonical", e)
	}
	if snap, e := publishMetricsStage(ctx, filepath.Join(dir, "absent"), dest, f, id); snap.identity != nil || e == nil {
		t.Fatal("unsynced staging directory published", e)
	}
	if snap, e := publishMetricsStage(ctx, dir, filepath.Join(dir, "absent", "metrics.db"), f, id); snap.identity != nil || e == nil {
		t.Fatal("kernel link failure was not propagated", e)
	}
	snap, e := publishMetricsStage(ctx, dir, dest, f, id)
	if e != nil {
		t.Fatal(e)
	}
	// Replace the private alias after a successful link. The published inode
	// is still valid but the unknown staging name must not be deleted.
	if e = os.Rename(f.Name(), f.Name()+".owned"); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(f.Name(), []byte("foreign"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = verifyPublishedMetrics(ctx, dir, snap); e == nil || snap.discard() {
		t.Fatal("changed staging alias accepted or removed", e)
	}
	if e = os.Rename(dest, dest+".owned"); e != nil {
		t.Fatal(e)
	}
	if e = verifyPublishedMetrics(ctx, dir, snap); e == nil {
		t.Fatal("lost published path verified")
	}
}

func TestMetricsSourceRefusalAfterPublication(t *testing.T) {
	for _, step := range []int{2, 3} {
		t.Run(map[int]string{2: "after publication", 3: "after connection"}[step], func(t *testing.T) {
			dir := privateStoreDir(t)
			calls := 0
			db, snap, e := createMissingMetrics(t.Context(), dir, func() error {
				calls++
				if calls == step {
					return errFixtureIO
				}
				return nil
			})
			if db != nil || !errors.Is(e, errFixtureIO) || snap.identity == nil {
				t.Fatal("source failure after publication not retained", e)
			}
			if e = verifyPublishedMetrics(t.Context(), dir, snap); e != nil {
				t.Fatal("verified image lost after failed startup", e)
			}
			if reported := metricsRestoreError(dir, snap, errFixtureIO); !errors.Is(reported, errFixtureIO) || !strings.Contains(reported.Error(), snap.path) {
				t.Fatal("no recovery receipt", reported)
			}
			if !snap.discard() {
				t.Fatal("own fixture cleanup failed")
			}
		})
	}
	dir := privateStoreDir(t)
	dest := filepath.Join(dir, "metrics.db")
	db, snap, e := createMissingMetrics(t.Context(), dir, func() error { return os.WriteFile(dest, []byte("collision"), 0600) })
	if db != nil || !errors.Is(e, os.ErrExist) || snap.identity != nil {
		t.Fatal("late destination collision not refused", e)
	}
	names, e := os.ReadDir(dir)
	if e != nil || len(names) != 1 || names[0].Name() != "metrics.db" {
		t.Fatal("unpublished owned stage not cleaned", e)
	}
}

func TestMetricsRestoreRefusalDuringFinalStartup(t *testing.T) {
	for _, mode := range []string{"main WAL fault", "source moved", "published name replaced"} {
		t.Run(mode, func(t *testing.T) {
			dir, key := currentMainOnlyFixture(t, true)
			guard, e := os.Open(dir) // #nosec G304 -- Exact private disposable fixture directory.
			if e != nil {
				t.Fatal(e)
			}
			defer func() { _ = guard.Close() }()
			s := &Store{dir: dir, guard: guard}
			anchor, e := s.checkedDir()
			if e != nil {
				t.Fatal(e)
			}
			main, e := inspectStorageFile(anchor, "main.db", 2, nil)
			if e != nil {
				t.Fatal(e)
			}
			actual := main.db
			defer func() { _ = actual.Close() }()
			moved := dir + "-detached"
			detached := false
			defer func() {
				if detached {
					if e := os.Rename(moved, dir); e != nil {
						t.Error(e)
					}
				}
			}()
			foreign := filepath.Join(t.TempDir(), "foreign.db")
			if e = os.WriteFile(foreign, nil, 0600); e != nil {
				t.Fatal(e)
			}
			main.db = sql.OpenDB(authFixtureConnector{drv: actual.Driver(), dsn: databaseDSN(filepath.Join(anchor, "main.db"), false), before: func(q string) error {
				if q != "PRAGMA journal_mode=WAL" {
					return nil
				}
				switch mode {
				case "main WAL fault":
					return errFixtureIO
				case "source moved":
					e := os.Rename(dir, moved)
					detached = e == nil
					return e
				default:
					dest := filepath.Join(dir, "metrics.db")
					if e := os.Remove(dest); e != nil {
						return e
					}
					return os.Symlink(foreign, dest)
				}
			}})
			defer func() { _ = main.db.Close() }()
			metrics := storageFile{name: "metrics.db"}
			snap, e := s.restoreMissingMetrics(t.Context(), anchor, &main, &metrics, key)
			if metrics.db != nil {
				_ = metrics.db.Close()
			}
			if e == nil || snap.identity == nil {
				t.Fatal("post-publication startup failure ignored", e)
			}
			if detached {
				if e = os.Rename(moved, dir); e != nil {
					t.Fatal(e)
				}
				detached = false
			}
			receipt := snap.receipt()
			if mode == "published name replaced" {
				if receipt != snap.staging {
					t.Fatal("verified stage missing from receipt")
				}
				if info, e := os.Stat(foreign); e != nil || info.Size() != 0 {
					t.Fatal("foreign metrics inode modified", e)
				}
			}
			if e = verifyEmptyMetrics(t.Context(), receipt, snap.identity); e != nil {
				t.Fatal("verified metrics image lost after refusal", e)
			}
		})
	}
}
