package store

import (
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"strings"
)

//go:embed migrations/main_001.sql
var mainV1 string

//go:embed migrations/metrics_001.sql
var metricsV1 string

const supportedVersion = 1

type rowReader interface{ QueryRow(string, ...any) *sql.Row }

func readVersion(db rowReader) (int, error) {
	var marker int
	if e := db.QueryRow("PRAGMA user_version").Scan(&marker); e != nil {
		return 0, e
	}
	check := func(n int) error {
		if n < 0 || n > supportedVersion {
			return fmt.Errorf("unsupported schema version %d (maximum %d)", n, supportedVersion)
		}
		return nil
	}
	if e := check(marker); e != nil {
		return 0, e
	}
	var exists int
	if e := db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='meta'").Scan(&exists); e != nil {
		return 0, e
	}
	if exists == 0 {
		return 0, nil
	}
	var stored string
	if e := db.QueryRow("SELECT value FROM meta WHERE key='schema_version'").Scan(&stored); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, e
	}
	n, e := strconv.Atoi(stored)
	if e != nil || strconv.Itoa(n) != stored {
		return 0, errors.New("invalid stored schema version")
	}
	if e = check(n); e != nil {
		return 0, e
	}
	if marker > 0 && n != marker {
		return 0, fmt.Errorf("schema versions disagree: %d and %d", marker, n)
	}
	return n, nil
}

const metaV1 = "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL)"

type schemaKey struct{ kind, name string }
type catalogReader interface {
	Query(string, ...any) (*sql.Rows, error)
}

func catalog(q catalogReader) (map[schemaKey]string, error) {
	rows, err := q.Query("SELECT type,name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' AND sql IS NOT NULL")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[schemaKey]string{}
	for rows.Next() {
		var key schemaKey
		var ddl string
		if e := rows.Scan(&key.kind, &key.name, &ddl); e != nil {
			return nil, e
		}
		out[key] = ddl
	}
	return out, rows.Err()
}

// Use SQLite's own normalized catalog from the embedded migration, rather than
// maintaining a second hand-written copy of the CHECKs, indexes and columns.
func expectedCatalog(schema string) (map[schemaKey]string, error) {
	ref, e := sql.Open("sqlite", ":memory:")
	if e != nil {
		return nil, e // servox-cov:uncovered: The SQLite driver is registered at initialization and this in-memory DSN is a constant.
	}
	defer func() { _ = ref.Close() }()
	ref.SetMaxOpenConns(1)
	if _, e = ref.Exec(metaV1); e != nil {
		return nil, e // servox-cov:uncovered: Fixed valid bootstrap DDL runs in a newly opened private in-memory database; failure would require engine or resource failure.
	}
	if _, e = ref.Exec(schema); e != nil {
		return nil, e
	}
	return catalog(ref)
}

type legacyTable struct{ rename, copy, drop string }

func supportedLegacy(key schemaKey, ddl string, main bool) (legacyTable, bool) {
	knownTable := key.name == "meta" || main && key.name == "setting"
	if key.kind != "table" || !knownTable {
		return legacyTable{}, false
	}
	compact := strings.ToLower(strings.Join(strings.Fields(ddl), ""))
	prefix := "createtable" + key.name + "(keytextprimarykey"
	if compact != prefix+",valuetextnotnull)" && compact != prefix+"notnull,valuetextnotnull)" {
		return legacyTable{}, false
	}
	if key.name == "meta" {
		return legacyTable{"ALTER TABLE meta RENAME TO servox_legacy_meta", "INSERT INTO meta(key,value) SELECT key,value FROM servox_legacy_meta", "DROP TABLE servox_legacy_meta"}, true
	}
	return legacyTable{"ALTER TABLE setting RENAME TO servox_legacy_setting", "INSERT INTO setting(key,value) SELECT key,value FROM servox_legacy_setting", "DROP TABLE servox_legacy_setting"}, true
}

func migrate(db *sql.DB, schema string) error {
	var mode string
	if e := db.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode); e != nil {
		return e
	}
	if !strings.EqualFold(mode, "wal") {
		return errors.New("SQLite WAL mode unavailable")
	}
	tx, e := db.Begin()
	if e != nil {
		return e
	}
	defer func() { _ = tx.Rollback() }()
	version, e := readVersion(tx)
	if e != nil {
		return e
	}
	if version == supportedVersion {
		return tx.Commit()
	}
	actual, e := catalog(tx)
	if e != nil {
		return e
	}
	desired, e := expectedCatalog(schema)
	if e != nil {
		return e
	}
	var repairs []legacyTable
	for key, ddl := range actual {
		if desired[key] == ddl {
			continue
		}
		plan, ok := supportedLegacy(key, ddl, schema == mainV1)
		if !ok {
			return fmt.Errorf("unsupported unversioned schema: %s %q", key.kind, key.name)
		}
		repairs = append(repairs, plan)
	}
	for _, step := range repairs {
		if _, e = tx.Exec(step.rename); e != nil {
			return e
		}
	}
	if _, e = tx.Exec(metaV1); e != nil {
		return e
	}
	if _, e = tx.Exec(schema); e != nil {
		return e
	}
	// Constraint failures roll back every rename and copy; no user rows or
	// version markers are changed until the full postcondition is satisfied.
	for _, step := range repairs {
		if _, e = tx.Exec(step.copy); e != nil {
			return fmt.Errorf("legacy rows violate the v1 schema: %w", e)
		}
		if _, e = tx.Exec(step.drop); e != nil {
			return e
		}
	}
	actual, e = catalog(tx)
	if e != nil {
		return e
	}
	if !maps.Equal(actual, desired) {
		return errors.New("schema does not match v1 after migration")
	}
	if _, e = tx.Exec("INSERT INTO meta(key,value) VALUES('schema_version','1') ON CONFLICT(key) DO UPDATE SET value=excluded.value"); e != nil {
		return e
	}
	if _, e = tx.Exec("PRAGMA user_version=1"); e != nil {
		return e
	}
	return tx.Commit()
}
