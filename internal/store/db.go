// Package store owns the two Servox SQLite databases and all SQL access.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

type Store struct {
	main, metrics *sql.DB
	dir           string
	guard         *os.File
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
func connectFile(path string) (*sql.DB, error) {
	u := url.URL{Scheme: "file", Path: path}
	q := u.Query()
	q.Set("mode", "rw")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	u.RawQuery = q.Encode()
	db, e := sql.Open("sqlite", u.String())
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
func (s *Store) openDatabases(abs string, currentOnly bool) error {
	var e error
	open := openFile
	if currentOnly {
		open = connectFile
	}
	s.main, e = open(filepath.Join(abs, "main.db"))
	if e != nil {
		return e
	}
	s.metrics, e = open(filepath.Join(abs, "metrics.db"))
	if e != nil {
		return errors.Join(e, s.main.Close())
	}
	for _, entry := range []struct {
		name string
		db   *sql.DB
	}{{"main", s.main}, {"metrics", s.metrics}} {
		version, e := readVersion(entry.db)
		if currentOnly && e == nil && version != supportedVersion {
			e = errors.New("owner policy requires an initialized current schema")
		}
		if e != nil {
			return errors.Join(fmt.Errorf("%s.db: %w", entry.name, e), s.main.Close(), s.metrics.Close())
		}
	}
	if currentOnly {
		return nil
	} // Never initialize or migrate on a policy request.
	for _, entry := range []struct {
		name      string
		db        *sql.DB
		migration string
	}{{"main", s.main, mainV1}, {"metrics", s.metrics, metricsV1}} {
		if e := migrate(entry.db, entry.migration); e != nil {
			return errors.Join(fmt.Errorf("%s.db: %w", entry.name, e), s.main.Close(), s.metrics.Close())
		}
	}
	return nil
}

func (s *Store) Close() error {
	e := errors.Join(s.main.Close(), s.metrics.Close())
	if s.guard != nil {
		if closeErr := s.guard.Close(); !errors.Is(closeErr, os.ErrClosed) {
			e = errors.Join(e, closeErr)
		}
	}
	return e
}
func (s *Store) SchemaVersion() int { return supportedVersion }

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
func (s *Store) rekeyTransaction(ctx context.Context, fn func(*Tx) error) (rolledBack bool, err error) {
	conn, e := s.main.Conn(ctx)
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
	return putSetting(ctx, s.main, key, value)
}
func (t *Tx) GetSetting(ctx context.Context, key string) (json.RawMessage, bool, error) {
	return readSetting(ctx, t.db, key)
}
func (t *Tx) PutSetting(ctx context.Context, key string, value json.RawMessage) error {
	return putSetting(ctx, t.db, key, value)
}
