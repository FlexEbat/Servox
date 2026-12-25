package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
)

const migrationBackupName = "main.db.pre-v2"

type migrationReader interface {
	rowReader
	catalogReader
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// Read-only verification of the committed v1 key check. Uninitialized stores
// are eligible only if there are no existing credentials or authentication
// artifacts; no new check is created as part of the schema migration.
func verifyV1MigrationKey(ctx context.Context, q migrationReader, key KeyCheck) error {
	var check string
	e := q.QueryRowContext(ctx, readCheck).Scan(&check)
	if e == nil {
		if key == nil {
			return ErrWrongKey
		}
		if _, ok := key.ReadCheck(check); !ok {
			return ErrWrongKey
		}
		return nil
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	protected, e := protectedRows(ctx, q, historicalSchemaVersion)
	if e != nil {
		return e
	}
	if protected {
		return ErrWrongKey
	}
	return nil
}

func checkMigrationCatalog(q migrationReader, schema string, version int) error {
	n, e := readVersionLimit(q, version)
	if e != nil {
		return e
	}
	if n != version {
		return errors.New("unexpected migration schema version")
	}
	want, e := expectedCatalog(schema)
	if e != nil {
		return e
	}
	got, e := catalog(q)
	if e != nil {
		return e
	}
	if !maps.Equal(got, want) {
		return errors.New("database catalog does not match the migration source or target")
	}
	return nil
}
func checkMigrationIntegrity(ctx context.Context, q migrationReader) error {
	var result string
	if e := q.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); e != nil {
		return e
	}
	if result != "ok" {
		return errors.New("database integrity check failed")
	}
	rows, e := q.QueryContext(ctx, "PRAGMA foreign_key_check")
	if e != nil {
		return e
	}
	defer func() { _ = rows.Close() }()
	if rows.Next() {
		return errors.New("database foreign key check failed")
	}
	return rows.Err()
}

func verifyMigrationSnapshot(ctx context.Context, uri string, key KeyCheck) error {
	return verifyMigrationSnapshotMode(ctx, uri, key, false)
}
func verifyMigrationSnapshotMode(ctx context.Context, uri string, key KeyCheck, immutable bool) error {
	// A SQLite online backup is self-contained, including committed WAL pages.
	// Verify the private snapshot and its published identity, never a caller-selected file.
	db, e := sql.Open("sqlite", snapshotDSN(uri, immutable))
	if e != nil {
		return e // servox-cov:uncovered: SQLite driver is registered and the file URI is constructed from the owned snapshot.
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	if e = checkMigrationCatalog(db, mainV1, 1); e != nil {
		return e
	}
	if e = checkMigrationIntegrity(ctx, db); e != nil {
		return e
	}
	return verifyV1MigrationKey(ctx, db, key)
}

// upgradeMainV2 runs only during controlled startup, while an exclusive lock
// on the checked private directory excludes supported old and new processes.
// An immediate SQLite transaction holds a write reservation without modifying
// any row before the verified, durable no-replace snapshot is published.
func (s *Store) upgradeMainV2(ctx context.Context, key KeyCheck) error {
	anchor, e := s.checkedDir()
	if e != nil {
		return e
	}
	name := filepath.Join(anchor, "main.db")
	source, e := regularDatabase(name)
	if e != nil {
		return e
	}
	if source == nil {
		return errors.New("migration source missing")
	}
	db, e := connectFileMode(name, true)
	if e != nil {
		return e // servox-cov:uncovered: Registered SQLite driver and fixed URI options; source opening occurs during reservedTransaction.
	}
	defer func() { _ = db.Close() }()
	return s.upgradeMainV2Transaction(ctx, key, db, anchor, source)
}

func (s *Store) upgradeMainV2Transaction(ctx context.Context, key KeyCheck, db *sql.DB, anchor string, source os.FileInfo) error {
	var backup ownedSnapshot
	rolledBack, e := reservedTransaction(ctx, db, func(t *Tx) error {
		if e := checkMigrationCatalog(t.db, mainV1, 1); e != nil {
			return e
		}
		if e := verifyV1MigrationKey(ctx, t.db, key); e != nil {
			return e
		}
		if e := checkMigrationIntegrity(ctx, t.db); e != nil {
			return e
		}
		if e := s.checkMigrationSource(anchor, source); e != nil {
			return e
		}
		var e error
		backup, e = backupAt(ctx, anchor, filepath.Join(anchor, migrationBackupName), func(c context.Context, uri string, immutable bool) error {
			return verifyMigrationSnapshotMode(c, uri, key, immutable)
		})
		if e != nil {
			return e
		}
		if e = s.checkMigrationSource(anchor, source); e != nil {
			return e
		}
		if _, e = t.db.ExecContext(ctx, mainV2); e != nil {
			return e
		}
		if e = writeSchemaVersion(t.db, mainSchemaVersion); e != nil {
			return e
		}
		if e = checkMigrationCatalog(t.db, mainV1+mainV2, mainSchemaVersion); e != nil {
			return e
		}
		if e = checkMigrationIntegrity(ctx, t.db); e != nil {
			return e
		}
		if e = s.checkMigrationSource(anchor, source); e != nil {
			return e
		}
		return backup.validate()
	})
	if e != nil {
		// Once Commit has been requested the outcome may be ambiguous. Retain
		// the verified backup; only discard our own inode on confirmed rollback.
		if backup.path != "" && (!rolledBack || !backup.discard()) {
			return fmt.Errorf("storage upgrade failed; inspect recovery location %q: %w", filepath.Join(s.dir, filepath.Base(backup.receipt())), e)
		}
		return e
	}
	if e = s.checkMigrationSource(anchor, source); e != nil {
		return fmt.Errorf("storage upgrade requires recovery copy %q: %w", filepath.Join(s.dir, filepath.Base(backup.receipt())), e)
	}
	if e = checkMigrationCatalog(s.main, mainV1+mainV2, mainSchemaVersion); e != nil {
		return fmt.Errorf("storage upgrade requires recovery copy %q: %w", filepath.Join(s.dir, filepath.Base(backup.receipt())), e)
	}
	if e = checkMigrationIntegrity(ctx, s.main); e != nil {
		return fmt.Errorf("storage upgrade requires recovery copy %q: %w", filepath.Join(s.dir, filepath.Base(backup.receipt())), e)
	}
	if e = backup.finalize(); e != nil {
		return fmt.Errorf("storage upgrade requires recovery copy %q: %w", filepath.Join(s.dir, filepath.Base(backup.receipt())), e)
	}
	return nil
}

func (s *Store) checkMigrationSource(anchor string, original os.FileInfo) error {
	if _, e := s.checkedDir(); e != nil {
		return e
	}
	current, e := regularDatabase(filepath.Join(anchor, "main.db"))
	if e != nil {
		return e
	}
	if current == nil || !os.SameFile(original, current) {
		return errors.New("migration source replaced")
	}
	return nil
}

// Validate pre-versioned input before the historical v1 repair can write.
// Recognized legacy meta/setting tables and exact existing v1 table shapes
// are the only supported source shapes. A present key check must authenticate;
// without one, every known protected row category must be empty.
func verifyLegacyMigrationKey(ctx context.Context, db *sql.DB, existing map[schemaKey]string, key KeyCheck) error {
	want, e := expectedCatalog(mainV1)
	if e != nil {
		return e // servox-cov:uncovered: Embedded v1 schema is exercised directly in migration tests; in-memory reference construction can fail only from engine or resource failure.
	}
	for k, ddl := range existing {
		if want[k] == ddl {
			continue
		}
		if _, ok := supportedLegacy(k, ddl, true); !ok {
			return errors.New("unsupported unversioned main schema")
		}
	}
	has := func(name string) bool { _, ok := existing[schemaKey{"table", name}]; return ok }
	if has("meta") {
		var check string
		e = db.QueryRowContext(ctx, readCheck).Scan(&check)
		if e == nil {
			if key == nil {
				return ErrWrongKey
			}
			if _, ok := key.ReadCheck(check); !ok {
				return ErrWrongKey
			}
			return nil
		}
		if !errors.Is(e, sql.ErrNoRows) {
			return e
		}
	}
	checks := []struct{ table, sql string }{
		{"meta", `SELECT EXISTS(SELECT 1 FROM meta WHERE (key IN ('recovery_hmac','setup_active','setup_spent') OR key GLOB 'pre:*') AND value<>'')`},
		{"user", `SELECT EXISTS(SELECT 1 FROM user WHERE password_hash<>'' OR totp_secret_enc<>'')`},
		{"server_credential", `SELECT EXISTS(SELECT 1 FROM server_credential WHERE private_key_enc<>'')`},
		{"variable", `SELECT EXISTS(SELECT 1 FROM variable WHERE value_enc<>'')`},
		{"channel", `SELECT EXISTS(SELECT 1 FROM channel WHERE config_enc<>'')`},
		{"ansible_project", `SELECT EXISTS(SELECT 1 FROM ansible_project WHERE git_key_enc<>'' OR vault_password_enc<>'')`},
		{"setting", `SELECT EXISTS(SELECT 1 FROM setting AS s,json_tree(s.value) AS j WHERE s.key='oidc' AND j.type='text' AND j.atom GLOB 'v[0-9]*:*')`},
		{"session", `SELECT EXISTS(SELECT 1 FROM session)`},
		{"api_token", `SELECT EXISTS(SELECT 1 FROM api_token)`},
		{"recovery_code", `SELECT EXISTS(SELECT 1 FROM recovery_code)`},
	}
	for _, c := range checks {
		if !has(c.table) {
			continue
		}
		var protected bool
		if e = db.QueryRowContext(ctx, c.sql).Scan(&protected); e != nil {
			return e
		}
		if protected {
			return ErrWrongKey
		}
	}
	return nil
}

// A stamped v2 database without precisely the candidate schema is not a
// supported current database. Other v1 table shapes remain unchanged.
func verifyCandidateSchema(db *sql.DB) error {
	want, e := expectedCatalog(mainV2)
	if e != nil {
		return e // servox-cov:uncovered: Embedded v2 migration is exercised directly; the private in-memory reference has no external inputs.
	}
	var ddl string
	if e = db.QueryRow("SELECT sql FROM sqlite_schema WHERE type='table' AND name='server_credential_candidate'").Scan(&ddl); e != nil {
		return e
	}
	if ddl != want[schemaKey{"table", "server_credential_candidate"}] {
		return errors.New("invalid candidate credential schema")
	}
	return nil
}
