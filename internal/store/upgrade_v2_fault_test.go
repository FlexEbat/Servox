package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func migrationDSN(anchor string) string {
	u := url.URL{Scheme: "file", Path: filepath.Join(anchor, "main.db")}
	q := u.Query()
	q.Set("mode", "rw")
	q.Set("_txlock", "immediate")
	q.Add("_pragma", "foreign_keys(1)")
	u.RawQuery = q.Encode()
	return u.String()
}

func TestMainV2FaultsNeverStampPartialMigration(t *testing.T) {
	for _, tc := range []struct {
		name, op, query string
		occurrence      int
	}{
		{"begin", "begin", "", 1},
		{"version", "query", "PRAGMA user_version", 1},
		{"catalog", "query", "SELECT type,name,sql", 1},
		{"check", "query", readCheck, 1},
		{"integrity", "query", "PRAGMA integrity_check", 1},
		{"foreign key", "query", "PRAGMA foreign_key_check", 1},
		{"DDL", "exec", mainV2, 1},
		{"metadata version", "exec", "INSERT INTO meta(key,value) VALUES('schema_version','2')", 1},
		{"pragma version", "exec", "PRAGMA user_version=2", 1},
		{"catalog postcondition", "query", "SELECT type,name,sql", 2},
		{"integrity postcondition", "query", "PRAGMA integrity_check", 2},
		{"foreign key postcondition", "query", "PRAGMA foreign_key_check", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, main, metrics, key := legacyV1Fixture(t, true)
			if _, e := main.Exec("INSERT INTO setting(key,value) VALUES('retention.jobs_days','54')"); e != nil {
				t.Fatal(e)
			}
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
			f := &dbFault{operation: tc.op, match: tc.query, occurrence: tc.occurrence}
			db := sql.OpenDB(failConnector{base: s.main.Driver(), path: migrationDSN(anchor), f: f})
			db.SetMaxOpenConns(1)
			defer func() { _ = db.Close() }()
			e = s.upgradeMainV2Transaction(t.Context(), key, db, anchor, info)
			if !errors.Is(e, errFixtureIO) {
				t.Fatal("fault was not reported", tc.name, e)
			}
			n, e := readVersion(s.main)
			if e != nil || n != 1 {
				t.Fatal("fault stamped v2", n, e)
			}
			v, ok, e := s.GetSetting(t.Context(), "retention.jobs_days")
			if e != nil || !ok || string(v) != "54" || s.VerifyKey(t.Context(), key) != nil {
				t.Fatal("migration failure changed prior state")
			}
			var count int
			if e = s.main.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name='server_credential_candidate'").Scan(&count); e != nil || count != 0 {
				t.Fatal("DDL partially committed")
			}
			if _, e = os.Lstat(filepath.Join(dir, migrationBackupName)); !os.IsNotExist(e) {
				t.Fatal("confirmed rollback retained its own backup", e)
			}
		})
	}
}

func TestMainV2BackupAlreadyDurableBeforeFirstSchemaStatement(t *testing.T) {
	dir, main, metrics, key := legacyV1Fixture(t, true)
	if _, e := main.Exec("INSERT INTO setting(key,value) VALUES('retention.jobs_days','54')"); e != nil {
		t.Fatal(e)
	}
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
	var observed bool
	db := sql.OpenDB(authFixtureConnector{drv: s.main.Driver(), dsn: migrationDSN(anchor), before: func(q string) error {
		if q != mainV2 {
			return nil
		}
		name := filepath.Join(dir, migrationBackupName)
		f, e := os.Stat(name)
		if e != nil {
			return e
		}
		if f.Mode().Perm() != 0600 {
			t.Fatal("published backup not private")
		}
		u := (&url.URL{Scheme: "file", Path: name}).String()
		if e = verifyMigrationSnapshot(t.Context(), u, key); e != nil {
			return e
		}
		observed = true
		return errFixtureIO
	}})
	db.SetMaxOpenConns(1)
	defer func() { _ = db.Close() }()
	if e = s.upgradeMainV2Transaction(t.Context(), key, db, anchor, info); !errors.Is(e, errFixtureIO) || !observed {
		t.Fatal("DDL attempted without verified backup", e)
	}
	if _, e = os.Stat(filepath.Join(dir, migrationBackupName)); !os.IsNotExist(e) {
		t.Fatal("known rollback did not discard its own snapshot")
	}
}

type uncertainMigrationConnector struct {
	failConnector
	commit bool
}

func (c uncertainMigrationConnector) Connect(ctx context.Context) (driver.Conn, error) {
	raw, e := c.failConnector.Connect(ctx)
	if e != nil {
		return nil, e
	}
	return &uncertainMigrationConn{failConn: raw.(*failConn), commit: c.commit}, nil
}

type uncertainMigrationConn struct {
	*failConn
	commit bool
}

func (c *uncertainMigrationConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, e := c.failConn.BeginTx(ctx, opts)
	if e != nil {
		return nil, e
	}
	return uncertainMigrationTx{Tx: tx, commit: c.commit}, nil
}

type uncertainMigrationTx struct {
	driver.Tx
	commit bool
}

func (t uncertainMigrationTx) Commit() error {
	// Model either possible engine outcome after an ambiguous acknowledgement.
	var e error
	if t.commit {
		e = t.Tx.Commit()
	} else {
		e = t.Rollback()
	}
	if e != nil {
		return e
	}
	return errFixtureIO
}
func TestMainV2AmbiguousCommitAlwaysRetainsRecovery(t *testing.T) {
	for _, committed := range []bool{false, true} {
		name := "rollback"
		if committed {
			name = "commit"
		}
		t.Run(name, func(t *testing.T) {
			dir, main, metrics, key := legacyV1Fixture(t, true)
			if _, e := main.Exec("INSERT INTO setting(key,value) VALUES('retention.jobs_days','54')"); e != nil {
				t.Fatal(e)
			}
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
			anchor, e := s.checkedDir()
			if e != nil {
				t.Fatal(e)
			}
			info, e := os.Stat(filepath.Join(anchor, "main.db"))
			if e != nil {
				t.Fatal(e)
			}
			db := sql.OpenDB(uncertainMigrationConnector{failConnector: failConnector{base: s.main.Driver(), path: migrationDSN(anchor), f: &dbFault{}}, commit: committed})
			db.SetMaxOpenConns(1)
			e = s.upgradeMainV2Transaction(t.Context(), key, db, anchor, info)
			if !errors.Is(e, errFixtureIO) || !strings.Contains(e.Error(), migrationBackupName) {
				t.Fatal("ambiguous migration lost recovery receipt", e)
			}
			if e = db.Close(); e != nil {
				t.Fatal(e)
			}
			if e = s.Close(); e != nil {
				t.Fatal(e)
			}
			backup := filepath.Join(dir, migrationBackupName)
			f, e := os.Stat(backup)
			if e != nil || f.Mode().Perm() != 0600 {
				t.Fatal("ambiguous migration lost private backup")
			}
			u := (&url.URL{Scheme: "file", Path: backup}).String()
			if e = verifyMigrationSnapshot(t.Context(), u, key); e != nil {
				t.Fatal(e)
			}
			current, e := OpenForServe(t.Context(), dir, key)
			if committed {
				if e != nil || current.SchemaVersion() != 2 {
					t.Fatal("coherent committed v2 did not reopen", e)
				}
				if e = current.Close(); e != nil {
					t.Fatal(e)
				}
			} else if current != nil || !errors.Is(e, os.ErrExist) {
				t.Fatal("retry replaced retained v1 recovery", e)
			}
			again, e := os.Stat(backup)
			if e != nil || !os.SameFile(f, again) {
				t.Fatal("replaced ambiguous recovery")
			}
		})
	}
}

type migrationCommitHook struct {
	failConnector
	after func() error
}

func (c migrationCommitHook) Connect(ctx context.Context) (driver.Conn, error) {
	conn, e := c.failConnector.Connect(ctx)
	if e != nil {
		return nil, e
	}
	return &migrationCommitConn{failConn: conn.(*failConn), after: c.after}, nil
}

type migrationCommitConn struct {
	*failConn
	after func() error
}

func (c *migrationCommitConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, e := c.failConn.BeginTx(ctx, opts)
	if e != nil {
		return nil, e
	}
	return migrationCommitTx{Tx: tx, after: c.after}, nil
}

type migrationCommitTx struct {
	driver.Tx
	after func() error
}

func (t migrationCommitTx) Commit() error {
	if e := t.Tx.Commit(); e != nil {
		return e
	}
	return t.after()
}

func TestMainV2DirectoryIdentityAfterCommitKeepsBackup(t *testing.T) {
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
	moved := dir + "-detached"
	detached := false
	defer func() {
		if detached {
			if e := os.Rename(moved, dir); e != nil {
				t.Error(e)
			}
		}
	}()
	db := sql.OpenDB(migrationCommitHook{failConnector: failConnector{base: s.main.Driver(), path: migrationDSN(anchor), f: &dbFault{}}, after: func() error { e := os.Rename(dir, moved); detached = e == nil; return e }})
	defer func() { _ = db.Close() }()
	e = s.upgradeMainV2Transaction(t.Context(), key, db, anchor, info)
	if e == nil || !strings.Contains(e.Error(), migrationBackupName) || !detached {
		t.Fatal("migration ignored directory identity after commit", e)
	}
	if e = os.Rename(moved, dir); e != nil {
		t.Fatal(e)
	}
	detached = false
	n, e := readVersionLimit(s.main, 2)
	if e != nil || n != 2 {
		t.Fatal("commit outcome not proven", n, e)
	}
	uri := (&url.URL{Scheme: "file", Path: filepath.Join(dir, migrationBackupName)}).String()
	if e = verifyMigrationSnapshot(t.Context(), uri, key); e != nil {
		t.Fatal("retained copy not verified", e)
	}
}
