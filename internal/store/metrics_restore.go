package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
	"modernc.org/sqlite"
)

// The only DDL for an omitted metrics database runs in private SQLite memory.
// Serialization produces a standalone image, written through our held fd.
func emptyMetricsImage(ctx context.Context) ([]byte, error) {
	db, e := sql.Open("sqlite", ":memory:")
	if e != nil {
		return nil, e // servox-cov:uncovered: SQLite driver is registered and the in-memory DSN is a fixed constant.
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	return buildEmptyMetricsImage(ctx, db)
}
func buildEmptyMetricsImage(ctx context.Context, db *sql.DB) ([]byte, error) {
	if e := initializeSchemaBody(db, metricsV1, metricsSchemaVersion); e != nil {
		return nil, e
	}
	if e := checkMigrationCatalog(db, metricsV1, metricsSchemaVersion); e != nil {
		return nil, e
	}
	if e := checkMigrationIntegrity(ctx, db); e != nil {
		return nil, e
	}
	return serializeMetricsImage(ctx, db)
}
func serializeMetricsImage(ctx context.Context, db *sql.DB) ([]byte, error) {
	conn, e := db.Conn(ctx)
	if e != nil {
		return nil, e
	}
	defer func() { _ = conn.Close() }()
	var image []byte
	e = conn.Raw(func(raw any) error {
		var err error
		image, err = raw.(interface{ Serialize() ([]byte, error) }).Serialize()
		return err
	})
	if e != nil {
		return nil, e // servox-cov:uncovered: SQLite Serialize on the verified private memory database can fail due to engine allocation or physical connection failure.
	}
	if len(image) == 0 {
		return nil, errors.New("empty serialized metrics image") // servox-cov:uncovered: SQLite Serialize returns a zero buffer only on allocation failure after reporting a positive image length.
	}
	return image, nil
}

// Only the freshly published metrics database uses this physical-connection
// guard. Keep the driver's native Unix VFS, WAL and locking; pin each physical
// open via a no-follow O_PATH descriptor and verify the actual SQLite path.
type metricsConnector struct {
	path, physical string
	identity       os.FileInfo
	immutable      bool
	drv            driver.Driver
}

// WAL/SHM are legitimate companions after the service starts using metrics.
// A reconnect must never follow a non-regular or non-private companion. On
// first publication the stronger absent-family check is required instead.
func verifyMetricsRuntimeFamily(path string, identity os.FileInfo) error {
	if e := ownedFilePath(path, identity); e != nil {
		return e
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		info, e := os.Lstat(path + suffix)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return errors.New("unsafe metrics companion")
		}
	}
	return nil
}

func (c metricsConnector) Driver() driver.Driver { return c.drv }
func (c metricsConnector) Connect(ctx context.Context) (driver.Conn, error) {
	f, e := os.OpenFile(c.path, unix.O_PATH|unix.O_NOFOLLOW, 0) // #nosec G304 -- Exact staged or published metrics name under the checked private directory.
	if e != nil {
		return nil, e
	}
	defer func() { _ = f.Close() }()
	return c.connectFD(ctx, f)
}
func (c metricsConnector) connectFD(ctx context.Context, f *os.File) (driver.Conn, error) {
	info, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !os.SameFile(info, c.identity) {
		return nil, errors.New("metrics descriptor identity changed")
	}
	if e = verifyMetricsRuntimeFamily(c.path, c.identity); e != nil {
		return nil, e
	}
	fdPath := "/proc/self/fd/" + strconv.FormatUint(uint64(f.Fd()), 10)
	dsn := databaseDSN(fdPath, false)
	if c.immutable {
		dsn = snapshotDSN((&url.URL{Scheme: "file", Path: fdPath}).String(), true)
	}
	base, e := sqlite.NewConnector(dsn)
	if e != nil {
		return nil, e // servox-cov:uncovered: The SQLite connector sees only the fixed numeric descriptor path and valid encoded DSN options.
	}
	raw, e := base.Connect(ctx)
	if e != nil {
		return nil, e
	}
	conn, ok := raw.(metricsPhysicalConn)
	if !ok {
		_ = raw.Close()                                                               // servox-cov:uncovered: The pinned SQLite connector returns its documented physical connection implementing every required driver interface.
		return nil, errors.New("SQLite metrics connection lacks expected interfaces") // servox-cov:uncovered: The pinned driver implements the checked interface; refuse an incompatible future driver instead of hiding methods.
	}
	if e = c.checkConnection(ctx, conn); e != nil {
		_ = conn.Close()
		return nil, e
	}
	return &guardedMetricsConn{metricsPhysicalConn: conn, path: c.path, identity: c.identity}, nil
}

// Preserve all optional native driver methods; guard connection reuse as well
// as first open so a lazy reconnect never follows a replaced metrics basename.
type metricsPhysicalConn interface {
	driver.Conn
	driver.ConnBeginTx
	driver.ConnPrepareContext
	driver.ExecerContext
	driver.QueryerContext
	driver.Pinger
	driver.SessionResetter
	driver.Validator
}
type guardedMetricsConn struct {
	metricsPhysicalConn
	path     string
	identity os.FileInfo
}

func (c *guardedMetricsConn) Unwrap() driver.Conn { return c.metricsPhysicalConn }
func (c *guardedMetricsConn) ResetSession(ctx context.Context) error {
	if verifyMetricsRuntimeFamily(c.path, c.identity) != nil {
		return driver.ErrBadConn
	}
	return c.metricsPhysicalConn.ResetSession(ctx)
}
func (c *guardedMetricsConn) IsValid() bool {
	return verifyMetricsRuntimeFamily(c.path, c.identity) == nil && c.metricsPhysicalConn.IsValid()
}

func (c metricsConnector) checkConnection(ctx context.Context, conn driver.QueryerContext) error {
	// database_list reports the native VFS's resolved main filename; no
	// schema/data reads or mutating PRAGMAs precede this second check.
	rows, e := conn.QueryContext(ctx, "PRAGMA database_list", nil)
	if e != nil {
		return e
	}
	defer func() { _ = rows.Close() }()
	values := make([]driver.Value, 3)
	if e = rows.Next(values); e != nil {
		return e
	}
	if values[1] != "main" || values[2] != c.physical {
		return errors.New("SQLite opened a different metrics pathname")
	}
	return verifyMetricsRuntimeFamily(c.path, c.identity)
}
func newGuardedMetricsDB(path string, info os.FileInfo, immutable bool) (*sql.DB, error) {
	if e := ownedSnapshotPath(path, info); e != nil {
		return nil, e
	}
	directory, e := filepath.EvalSymlinks(filepath.Dir(path))
	if e != nil {
		return nil, e // servox-cov:uncovered: The same directory was checked immediately above; only a concurrent pathname disappearance or OS resolution error can intervene before open.
	}
	base, e := sqlite.NewConnector(databaseDSN(path, false))
	if e != nil {
		return nil, e // servox-cov:uncovered: Fixed encoded DSN options for the registered SQLite connector are valid.
	}
	c := metricsConnector{path: path, physical: filepath.Join(directory, filepath.Base(path)), identity: info, immutable: immutable, drv: base.Driver()}
	db := sql.OpenDB(c)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	return db, nil
}
func openGuardedMetrics(ctx context.Context, path string, info os.FileInfo, immutable bool) (*sql.DB, error) {
	db, e := newGuardedMetricsDB(path, info, immutable)
	if e != nil {
		return nil, e
	}
	conn, e := db.Conn(ctx)
	if e != nil {
		_ = db.Close()
		return nil, e
	}
	if e = conn.Close(); e != nil {
		_ = db.Close() // servox-cov:uncovered: Local checked connection has not been exposed or used in a transaction; only a driver close failure could occur here.
		return nil, e  // servox-cov:uncovered: This first-use connection has no pending query or transaction and cannot already have been closed by a caller.
	}
	return db, nil
}

func verifyEmptyMetrics(ctx context.Context, path string, info os.FileInfo) error {
	db, e := openGuardedMetrics(ctx, path, info, true)
	if e != nil {
		return e
	}
	defer func() { _ = db.Close() }()
	if e = checkEmptyMetricsDB(ctx, db); e != nil {
		return e
	}
	return ownedSnapshotPath(path, info)
}
func checkEmptyMetricsDB(ctx context.Context, db *sql.DB) error {
	if e := checkMigrationCatalog(db, metricsV1, metricsSchemaVersion); e != nil {
		return e
	}
	if e := checkMigrationIntegrity(ctx, db); e != nil {
		return e
	}
	var count int
	if e := db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM metric_def)+(SELECT count(*) FROM sample_raw)+(SELECT count(*) FROM sample_5m)+(SELECT count(*) FROM snapshot)").Scan(&count); e != nil {
		return e
	}
	if count != 0 {
		return errors.New("restored metrics image is not empty")
	}
	return nil
}

// All writes before publication target our verified random staging inode.
// Set WAL mode there, close/checkpoint, then require a standalone file family.
func stageEmptyMetrics(ctx context.Context, anchor string) (file *os.File, info os.FileInfo, err error) {
	image, e := emptyMetricsImage(ctx)
	if e != nil {
		return nil, nil, e
	}
	return stageMetricsImage(ctx, anchor, image)
}
func stageMetricsImage(ctx context.Context, anchor string, image []byte) (file *os.File, info os.FileInfo, err error) {
	if e := ctx.Err(); e != nil {
		return nil, nil, e
	}
	f, e := os.CreateTemp(anchor, ".servox-metrics-*.tmp")
	if e != nil {
		return nil, nil, e
	}
	defer func() {
		if err != nil {
			if id, e := f.Stat(); e == nil {
				_ = removeOwnedSnapshot(f.Name(), id)
			}
			_ = f.Close()
		}
	}()
	id, e := f.Stat()
	if e != nil {
		return nil, nil, e // servox-cov:uncovered: Newly created private descriptor has not been handed out; only an OS stat failure can occur here.
	}
	if e = prepareMetricsStage(ctx, f, id, image); e != nil {
		return nil, nil, e
	}
	return f, id, nil
}
func prepareMetricsStage(ctx context.Context, f *os.File, id os.FileInfo, image []byte) error {
	// os.File.Write returns a non-nil error on any short write.
	if _, e := f.Write(image); e != nil {
		return e
	}
	db, e := openGuardedMetrics(ctx, f.Name(), id, false)
	if e != nil {
		return e
	}
	if e = errors.Join(configureMetricsStage(ctx, db), db.Close()); e != nil {
		return e
	}
	return finishMetricsStage(ctx, f, id)
}

// Confirm the catalog on the very connection that will enable WAL. Even a
// mistakenly opened empty foreign database cannot qualify for that write.
func configureMetricsStage(ctx context.Context, db *sql.DB) error {
	if e := checkEmptyMetricsDB(ctx, db); e != nil {
		return e
	}
	return enableWAL(db)
}
func finishMetricsStage(ctx context.Context, f *os.File, id os.FileInfo) error {
	// Even if the name changed, sync only the original held descriptor.
	if e := errors.Join(ownedSnapshotPath(f.Name(), id), f.Sync()); e != nil {
		return e
	}
	return verifyEmptyMetrics(ctx, f.Name(), id)
}
func publishMetricsStage(ctx context.Context, anchor, dest string, f *os.File, info os.FileInfo) (ownedSnapshot, error) {
	if e := ctx.Err(); e != nil {
		return ownedSnapshot{}, e
	}
	if e := verifyEmptyMetrics(ctx, f.Name(), info); e != nil {
		return ownedSnapshot{}, e
	}
	if e := syncDirectory(anchor); e != nil {
		return ownedSnapshot{}, e
	}
	if e := absentSnapshotFamily(dest); e != nil {
		return ownedSnapshot{}, e
	}
	published, e := linkSnapshot(f.Name(), dest, info)
	if e != nil {
		return published, e
	}
	return published, verifyPublishedMetrics(ctx, anchor, published)
}
func verifyPublishedMetrics(ctx context.Context, anchor string, published ownedSnapshot) error {
	if e := verifyEmptyMetrics(ctx, published.path, published.identity); e != nil {
		return e
	}
	if e := published.validate(); e != nil {
		return e
	}
	return syncDirectory(anchor)
}

// Create a complete verified metrics file and open its native connection
// before returning. Retain the staging hard link until startup checks finish.
func createMissingMetrics(ctx context.Context, anchor string, checkSource func() error) (db *sql.DB, snapshot ownedSnapshot, err error) {
	dest := filepath.Join(anchor, "metrics.db")
	if e := absentSnapshotFamily(dest); e != nil {
		return nil, ownedSnapshot{}, e
	}
	f, info, e := stageEmptyMetrics(ctx, anchor)
	if e != nil {
		return nil, ownedSnapshot{}, e
	}
	defer func() {
		if snapshot.staging == "" {
			_ = removeOwnedSnapshot(f.Name(), info)
		}
		_ = f.Close()
	}()
	if e = checkSource(); e != nil {
		return nil, ownedSnapshot{}, e
	}
	snapshot, e = publishMetricsStage(ctx, anchor, dest, f, info)
	if e != nil {
		return nil, snapshot, e
	}
	if e = checkSource(); e != nil {
		return nil, snapshot, e
	}
	db, e = openGuardedMetrics(ctx, dest, info, false)
	if e != nil {
		return nil, snapshot, e
	}
	if e = checkSource(); e != nil {
		_ = db.Close()
		return nil, snapshot, e
	}
	if e = snapshot.validate(); e != nil {
		_ = db.Close()
		return nil, snapshot, e
	}
	return db, snapshot, nil
}

var _ driver.Connector = metricsConnector{}
var _ metricsPhysicalConn = (*guardedMetricsConn)(nil)
