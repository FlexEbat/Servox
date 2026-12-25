// Package store owns the two Servox SQLite databases and all SQL access.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

type Store struct {
	main, metrics *sql.DB
	dir           string
	guard         *os.File
	mainVersion   int
}
type Tx struct{ db *sql.Tx }

func openFile(path string) (*sql.DB, error) {
	// Restrict freshly created files, even in an existing shared directory.
	name := filepath.Base(path)
	if name != "main.db" && name != "metrics.db" {
		return nil, errors.New("unexpected database filename")
	}
	directory, e := os.OpenRoot(filepath.Dir(path))
	if e != nil {
		return nil, e
	}
	defer func() { _ = directory.Close() }()
	if e := prepareDatabaseFile(directory, name); e != nil {
		return nil, e
	}
	return connectFile(path)
}

// Both normal startup and owner maintenance have already established the
// database files. Do not silently recreate one lost before SQLite's lazy open.
func connectFile(path string) (*sql.DB, error) { return connectFileMode(path, false) }
func databaseDSN(path string, immediate bool) string {
	u := url.URL{Scheme: "file", Path: path}
	q := u.Query()
	q.Set("mode", "rw")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	if immediate {
		q.Set("_txlock", "immediate")
		// Durability of schema markers must not depend on a driver's default.
		q.Add("_pragma", "synchronous(FULL)")
	}
	u.RawQuery = q.Encode()
	return u.String()
}
func connectFileMode(path string, immediate bool) (*sql.DB, error) {
	db, e := sql.Open("sqlite", databaseDSN(path, immediate))
	if e != nil {
		return nil, e // servox-cov:uncovered: The sqlite driver is registered at initialization and the URI is built by net/url.
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

type databaseDirectory interface {
	Lstat(string) (os.FileInfo, error)
	OpenFile(string, int, os.FileMode) (*os.File, error)
}

// prepareDatabaseFile checks and opens a path relative to the already confined
// directory handle. Keep SQLite's later lazy open separate from this OS step.
func prepareDatabaseFile(directory databaseDirectory, name string) error {
	info, e := directory.Lstat(name)
	if e == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", name)
	}
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	file, e := directory.OpenFile(name, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	return file.Close()
}

func Open(dataDir string) (*Store, error) { return ManagedOpen(dataDir, false) }

type openIntent uint8

const (
	openServing openIntent = iota
	openAdmin
	openExisting
	openRekey
)

func regularDatabase(path string) (os.FileInfo, error) {
	info, e := os.Lstat(path)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("database path is not a regular file")
	}
	return info, nil
}
func (s *Store) migrationLock() error {
	_, e := s.lockDirectory(unix.LOCK_EX, "data directory in use; stop Servox before upgrading storage")
	return e
}
func (s *Store) servingLock() error {
	return unix.Flock(int(s.guard.Fd()), unix.LOCK_SH|unix.LOCK_NB) // #nosec G115 -- Linux file descriptors fit in int.
}
func initializedVersion(version, maximum int) bool { return version >= 1 && version <= maximum }
func enableWAL(db *sql.DB) error {
	var mode string
	if e := db.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode); e != nil {
		return e
	}
	if !strings.EqualFold(mode, "wal") {
		return errors.New("SQLite WAL mode unavailable")
	}
	return nil
}

// A preflight is read-only: it neither creates missing files nor sets WAL.
// Repeat the same inspection under the exclusive lock before any schema change.
type storageFile struct {
	name    string
	info    os.FileInfo
	db      *sql.DB
	version int
}

func inspectStorageFile(anchor, name string, maximum int, previous os.FileInfo) (entry storageFile, err error) {
	entry.name = name
	path := filepath.Join(anchor, name)
	entry.info, err = regularDatabase(path)
	if err != nil {
		return entry, err
	}
	if previous != nil && (entry.info == nil || !os.SameFile(previous, entry.info)) {
		return entry, errors.New("database path replaced before migration")
	}
	if entry.info == nil {
		return entry, nil
	}
	entry.db, err = connectFile(path)
	if err != nil {
		return entry, err // servox-cov:uncovered: The registered driver accepts the fixed numeric and URL options; opening occurs lazily in the next query.
	}
	entry.version, err = readVersionLimit(entry.db, maximum)
	if err != nil {
		return entry, fmt.Errorf("%s: %w", name, err)
	}
	return entry, nil
}
func (f *storageFile) create(anchor string) (err error) {
	if f.db == nil {
		f.db, err = openFile(filepath.Join(anchor, f.name))
	}
	return err
}

// Existing administrative operations may use either supported main version,
// but only controlled service startup upgrades an initialized v1 database.
func (s *Store) openDatabases(ctx context.Context, anchor string, intent openIntent, key KeyCheck) error {
	return s.openDatabasePair(ctx, anchor, intent, key, intent == openRekey, nil, nil)
}
func (s *Store) openDatabasePair(ctx context.Context, anchor string, intent openIntent, key KeyCheck, exclusive bool, priorMain, priorMetrics os.FileInfo) (err error) {
	main, e := inspectStorageFile(anchor, "main.db", mainSchemaVersion, priorMain)
	if e != nil {
		if main.db != nil {
			_ = main.db.Close()
		}
		return e
	}
	metrics, e := inspectStorageFile(anchor, "metrics.db", metricsSchemaVersion, priorMetrics)
	var publication ownedSnapshot
	defer func() {
		if err != nil {
			err = metricsRestoreError(s.dir, publication, err)
			for _, f := range []storageFile{main, metrics} {
				if f.db != nil {
					err = errors.Join(err, f.db.Close())
				}
			}
		}
	}()
	if e != nil {
		return e
	}
	allowCreate := intent == openServing || intent == openAdmin
	if main.db == nil && (!allowCreate || metrics.db != nil) {
		return errors.New("existing main.db is required")
	}
	// A current main-only backup is a supported recovery input (metrics
	// are optional). Never synthesize missing metrics for an existing v1
	// migration or an administrative operation.
	restoreMetrics := intent == openServing && main.version == mainSchemaVersion && metrics.db == nil
	if metrics.db == nil && (!allowCreate || main.version != 0) && !restoreMetrics {
		return errors.New("existing metrics.db is required")
	}
	if main.version != 0 && metrics.version == 0 && !restoreMetrics || !allowCreate && (!initializedVersion(main.version, mainSchemaVersion) || metrics.version != metricsSchemaVersion) {
		return errors.New("initialized main and metrics schemas are required")
	}
	initialize := main.version == 0 || metrics.version == 0
	upgrade := intent == openServing && main.version == 1
	if (initialize || upgrade) && !exclusive {
		if e = s.migrationLock(); e != nil {
			return e
		}
		// Flock conversion may release our shared lock. Reinspect both names,
		// identities and versions under exclusive ownership. No writes have run.
		for _, f := range []*storageFile{&main, &metrics} {
			if f.db != nil {
				e = errors.Join(e, f.db.Close())
				f.db = nil
			}
		}
		if e != nil {
			return e // servox-cov:uncovered: Only SQLite driver close failure on the drained read-only preflight handles; no transaction or statement is pending.
		}
		return s.openDatabasePair(ctx, anchor, intent, key, true, main.info, metrics.info)
	}
	if restoreMetrics {
		if publication, e = s.restoreMissingMetrics(ctx, anchor, &main, &metrics, key); e != nil {
			return e
		}
	} else if initialize {
		if e = initializeStorage(ctx, anchor, &main, &metrics, intent, key); e != nil {
			return e
		}
	}
	s.main, s.metrics = main.db, metrics.db
	if intent == openServing && main.version == historicalSchemaVersion {
		if e = s.upgradeMainV2(ctx, key); e != nil {
			return e
		}
		main.version = mainSchemaVersion
	}
	s.mainVersion = main.version
	if !restoreMetrics {
		if main.version == mainSchemaVersion {
			if e = verifyCandidateSchema(s.main); e != nil {
				return e
			}
		}
		if e = configureStorage(s.main, s.metrics, intent, false); e != nil {
			return e
		}
	}
	if exclusive && intent != openRekey {
		return s.servingLock()
	}
	return nil
}

// A main-only current backup is not a schema upgrade: require the complete
// current catalog, integrity, exact established master key and the same held
// directory/source identity before creating a new empty metrics database.
// This path is reached only under the exclusive lock and with no metrics file.
func (s *Store) restoreMissingMetrics(ctx context.Context, anchor string, main, metrics *storageFile, key KeyCheck) (ownedSnapshot, error) {
	if e := checkMigrationCatalog(main.db, mainV1+mainV2, mainSchemaVersion); e != nil {
		return ownedSnapshot{}, e
	}
	if e := checkMigrationIntegrity(ctx, main.db); e != nil {
		return ownedSnapshot{}, e
	}
	if e := verifyEstablishedRestoreKey(ctx, main.db, key); e != nil {
		return ownedSnapshot{}, e
	}
	checkSource := func() error { return s.checkMigrationSource(anchor, main.info) }
	if e := checkSource(); e != nil {
		return ownedSnapshot{}, e
	}
	var snapshot ownedSnapshot
	var e error
	metrics.db, snapshot, e = createMissingMetrics(ctx, anchor, checkSource)
	if e != nil {
		return snapshot, e
	}
	// Metrics was configured and verified in staging. Only the already
	// established main connection needs its ordinary WAL setup here.
	if e = configureStorage(main.db, metrics.db, openServing, true); e != nil {
		return snapshot, e
	}
	if e = checkSource(); e != nil {
		return snapshot, e
	}
	return snapshot, snapshot.finalize()
}

func metricsRestoreError(dir string, publication ownedSnapshot, e error) error {
	if publication.identity != nil {
		return fmt.Errorf("metrics restore failed; inspect recovery location %q: %w", filepath.Join(dir, filepath.Base(publication.receipt())), e)
	}
	return e
}

func verifyEstablishedRestoreKey(ctx context.Context, db *sql.DB, key KeyCheck) error {
	if key == nil {
		return ErrWrongKey
	}
	var check string
	if e := db.QueryRowContext(ctx, readCheck).Scan(&check); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return ErrWrongKey
		}
		return e
	}
	if _, ok := key.ReadCheck(check); !ok {
		return ErrWrongKey
	}
	return nil
}

func initializeStorage(ctx context.Context, anchor string, main, metrics *storageFile, intent openIntent, key KeyCheck) error {
	if e := main.create(anchor); e != nil {
		return e
	}
	existing, e := catalog(main.db)
	if e != nil {
		return e
	}
	if len(existing) != 0 {
		if intent != openServing {
			return errors.New("unversioned storage requires controlled service startup")
		}
		if e = verifyLegacyMigrationKey(ctx, main.db, existing, key); e != nil {
			return e
		}
	}
	// Initialize metrics first; if interrupted, the empty main file and
	// initialized metrics together are a recoverable fresh installation.
	if metrics.version == 0 {
		if e := metrics.create(anchor); e != nil {
			return e
		}
		if e := migrate(metrics.db, metricsV1); e != nil {
			return e
		}
	}
	if len(existing) == 0 {
		if e := initializeSchema(main.db, mainV1+mainV2, mainSchemaVersion); e != nil {
			return e
		}
		main.version = mainSchemaVersion
	} else {
		// Preserve the historical exact v0 to v1 initializer and then
		// perform the protected, separately backed-up v1 to v2 step.
		if e := migrate(main.db, mainV1); e != nil {
			return e
		}
		main.version = historicalSchemaVersion
	}
	return nil
}

func configureStorage(main, metrics *sql.DB, intent openIntent, metricsReady bool) error {
	if intent == openExisting {
		return nil
	}
	if e := enableWAL(main); e != nil {
		return e
	}
	if intent != openRekey && !metricsReady {
		return enableWAL(metrics)
	}
	return nil
}
func (s *Store) Close() error {
	var e error
	if s.main != nil {
		e = s.main.Close()
	}
	if s.metrics != nil {
		e = errors.Join(e, s.metrics.Close())
	}
	if s.guard != nil {
		if closeErr := s.guard.Close(); !errors.Is(closeErr, os.ErrClosed) {
			e = errors.Join(e, closeErr)
		}
	}
	return e
}
func (s *Store) SchemaVersion() int { return s.mainVersion }

func (s *Store) Tx(ctx context.Context, fn func(*Tx) error) error {
	tx, e := s.main.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer func() { _ = tx.Rollback() }()
	if e = fn(&Tx{db: tx}); e != nil {
		return e
	}
	return tx.Commit()
}

// Rotation needs the driver's actual rollback acknowledgement before removing
// its recovery copy. Acquisition, every SQL statement and the final pre-commit
// decision honor the caller. Only the transaction lifetime is detached so
// database/sql cannot race to consume Rollback before this owner sees its result.
func (s *Store) rekeyTransaction(ctx context.Context, fn func(*Tx) error) (bool, error) {
	return reservedTransaction(ctx, s.main, fn)
}

func reservedTransaction(ctx context.Context, db *sql.DB, fn func(*Tx) error) (rolledBack bool, err error) {
	conn, e := db.Conn(ctx)
	if e != nil {
		return false, e
	}
	defer func() { _ = conn.Close() }()
	tx, e := conn.BeginTx(context.WithoutCancel(ctx), nil)
	if e != nil {
		return false, e
	}
	defer func() { _ = tx.Rollback() }()
	if e = fn(&Tx{db: tx}); e == nil {
		e = ctx.Err()
	}
	if e != nil {
		return tx.Rollback() == nil, e
	}
	// An error after requesting Commit is genuinely ambiguous: retain the copy.
	return false, tx.Commit()
}

type querier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func readSetting(ctx context.Context, q querier, key string) (json.RawMessage, bool, error) {
	var value string
	e := q.QueryRowContext(ctx, "SELECT value FROM setting WHERE key = ?", key).Scan(&value)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, false, nil
	}
	if e != nil {
		return nil, false, e
	}
	return json.RawMessage(value), true, nil
}
func putSetting(ctx context.Context, q querier, key string, value json.RawMessage) error {
	if !json.Valid(value) {
		return errors.New("setting value must be valid JSON")
	}
	_, e := q.ExecContext(ctx, "INSERT INTO setting(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, string(value))
	return e
}
func (s *Store) GetSetting(ctx context.Context, key string) (json.RawMessage, bool, error) {
	return readSetting(ctx, s.main, key)
}
func (s *Store) PutSetting(ctx context.Context, key string, value json.RawMessage) error {
	if key == "ssh.deny_cidrs" {
		return s.Tx(ctx, func(t *Tx) error { return t.PutSetting(ctx, key, value) })
	}
	return putSetting(ctx, s.main, key, value)
}
func (t *Tx) GetSetting(ctx context.Context, key string) (json.RawMessage, bool, error) {
	return readSetting(ctx, t.db, key)
}
func (t *Tx) PutSetting(ctx context.Context, key string, value json.RawMessage) error {
	if e := putSetting(ctx, t.db, key, value); e != nil {
		return e
	}
	if key == "ssh.deny_cidrs" {
		// Retire authorization obtained before even a subsequently reverted policy
		// write. The revision is nonsecret metadata, committed with the setting.
		revision := make([]byte, 32)
		_, _ = rand.Read(revision)
		return putMeta(ctx, t.db, candidatePolicyMarker, hex.EncodeToString(revision))
	}
	return nil
}
