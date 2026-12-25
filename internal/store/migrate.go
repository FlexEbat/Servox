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

//go:embed migrations/main_002.sql
var mainV2 string

const (
	// The historical initializer and reader remain explicitly v1.
	historicalSchemaVersion = 1
	mainSchemaVersion       = 2
	metricsSchemaVersion    = 1
)

type rowReader interface{ QueryRow(string, ...any) *sql.Row }

func readVersion(db rowReader) (int, error) { return readVersionLimit(db, historicalSchemaVersion) }

func readVersionLimit(db rowReader, maximum int) (int, error) {
	var marker int
	if e := db.QueryRow("PRAGMA user_version").Scan(&marker); e != nil {
		return 0, e
	}
	check := func(n int) error {
		if n < 0 || n > maximum {
			return fmt.Errorf("unsupported schema version %d (maximum %d)", n, maximum)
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
		if marker != 0 {
			return 0, errors.New("schema version marker without metadata")
		}
		return 0, nil
	}
	var stored string
	if e := db.QueryRow("SELECT value FROM meta WHERE key='schema_version'").Scan(&stored); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			if marker != 0 {
				return 0, errors.New("schema version marker without metadata")
			}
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
	if n != marker {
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
	return initializeSchema(db, schema, historicalSchemaVersion)
}

func initializeSchema(db *sql.DB, schema string, target int) error {
	if e := enableWAL(db); e != nil {
		return e
	}
	return initializeSchemaBody(db, schema, target)
}

// The same initialization transaction also builds a standalone in-memory
// image for an empty optional metrics database, without a pathname write.
func initializeSchemaBody(db *sql.DB, schema string, target int) error {
	tx, e := db.Begin()
	if e != nil {
		return e
	}
	defer func() { _ = tx.Rollback() }()
	version, e := readVersionLimit(tx, target)
	if e != nil {
		return e
	}
	if version == target {
		return tx.Commit()
	}
	if version != 0 {
		return errors.New("schema initialization requires unversioned storage")
	}
	actual, e := catalog(tx)
	if e != nil {
		return e
	}
	desired, e := expectedCatalog(schema)
	if e != nil {
		return e
	}
	if target == mainSchemaVersion && len(actual) != 0 {
		return errors.New("fresh v2 initialization requires empty storage")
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
		return errors.New("schema does not match after initialization")
	}
	if e = writeSchemaVersion(tx, target); e != nil {
		return e
	}
	return tx.Commit()
}

// Version values are compile-time migration steps, never external SQL.
func writeSchemaVersion(tx *sql.Tx, version int) error {
	var metadata, pragma string
	switch version {
	case 1:
		metadata = "INSERT INTO meta(key,value) VALUES('schema_version','1') ON CONFLICT(key) DO UPDATE SET value=excluded.value"
		pragma = "PRAGMA user_version=1"
	case 2:
		metadata = "INSERT INTO meta(key,value) VALUES('schema_version','2') ON CONFLICT(key) DO UPDATE SET value=excluded.value"
		pragma = "PRAGMA user_version=2"
	default:
		return errors.New("unsupported schema migration target")
	}
	if _, e := tx.Exec(metadata); e != nil {
		return e
	}
	_, e := tx.Exec(pragma)
	return e
}
