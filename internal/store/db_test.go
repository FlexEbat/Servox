package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func privateStoreDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(d, 0700); err != nil {
		t.Fatal(err)
	}
	return d
}

func newStore(t *testing.T) *Store {
	t.Helper()
	s, e := Open(privateStoreDir(t))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := s.Close(); e != nil {
			t.Error(e)
		}
	})
	return s
}
func TestS0A_4FreshStorage(t *testing.T) {
	// This is the original v1 initialization guarantee, retained as an
	// actual historical fixture. Current serving uses the separate v2 test.
	dir := privateStoreDir(t)
	for _, x := range []struct{ name, table, schema string }{
		{"main.db", "audit_event", mainV1}, {"metrics.db", "sample_raw", metricsV1},
	} {
		db, e := openFile(filepath.Join(dir, x.name))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = db.Close() })
		if e = migrate(db, x.schema); e != nil {
			t.Fatal(e)
		}
		var v, f, n int
		var journal string
		if e = db.QueryRow("PRAGMA user_version").Scan(&v); e != nil || v != 1 {
			t.Fatal("historical version", v, e)
		}
		if e = db.QueryRow("PRAGMA foreign_keys").Scan(&f); e != nil || f != 1 {
			t.Fatal("foreign keys", f, e)
		}
		if e = db.QueryRow("PRAGMA journal_mode").Scan(&journal); e != nil || journal != "wal" {
			t.Fatal("journal", journal, e)
		}
		if e = db.QueryRow("SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name=?", x.table).Scan(&n); e != nil || n != 1 {
			t.Fatal("missing table", x.table, e)
		}
		st, err := os.Stat(filepath.Join(dir, x.name))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm()&0077 != 0 {
			t.Fatal("database accessible to other users", x.name)
		}
	}
}
func TestS0A_4UnversionedStorageSurvives(t *testing.T) {
	dir := privateStoreDir(t)
	db, e := openFile(filepath.Join(dir, "main.db"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(`CREATE TABLE setting(key TEXT PRIMARY KEY,value TEXT NOT NULL); INSERT INTO setting VALUES('retention.jobs_days','54')`); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		s, e := Open(dir)
		if e != nil {
			t.Fatal(e)
		}
		v, ok, e := s.GetSetting(context.Background(), "retention.jobs_days")
		if e != nil || !ok || string(v) != "54" {
			t.Fatalf("legacy data: %s %t %v", v, ok, e)
		}
		if e = s.Close(); e != nil {
			t.Fatal(e)
		}
	}
}
func TestS0A_4RejectsFutureVersion(t *testing.T) {
	for _, name := range []string{"main.db", "metrics.db"} {
		t.Run(name, func(t *testing.T) {
			dir := privateStoreDir(t)
			s, e := Open(dir)
			if e != nil {
				t.Fatal(e)
			}
			if e = s.Close(); e != nil {
				t.Fatal(e)
			}
			db, e := openFile(filepath.Join(dir, name))
			if e != nil {
				t.Fatal(e)
			}
			if _, e = db.Exec("UPDATE meta SET value='42' WHERE key='schema_version'"); e != nil {
				t.Fatal(e)
			}
			if e = db.Close(); e != nil {
				t.Fatal(e)
			}
			if _, e = Open(dir); e == nil || !strings.Contains(e.Error(), "42") {
				t.Fatalf("future version not reported: %v", e)
			}
		})
	}
}
func TestS0A_6LiteralKeysAndRollback(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	k := "x'_%\\;"
	for _, v := range []string{"true", "false"} {
		if e := s.PutSetting(ctx, k, json.RawMessage(v)); e != nil {
			t.Fatal(e)
		}
	}
	if _, ok, e := s.GetSetting(ctx, "x"); e != nil || ok {
		t.Fatalf("nonexistent key: %v %v", ok, e)
	}
	if e := s.PutSetting(ctx, k, json.RawMessage("bad json")); e == nil {
		t.Fatal("invalid JSON accepted")
	}
	stop := errors.New("abort")
	if e := s.Tx(ctx, func(tx *Tx) error {
		if e := tx.PutSetting(ctx, k, json.RawMessage("true")); e != nil {
			return e
		}
		return stop
	}); !errors.Is(e, stop) {
		t.Fatal(e)
	}
	if v, ok, e := s.GetSetting(ctx, k); e != nil || !ok || string(v) != "false" {
		t.Fatalf("rolled-back value changed: %s, %v", v, e)
	}
}
func TestS0A_6IDNeverReusedAndForeignKeys(t *testing.T) {
	s := newStore(t)
	a, e := s.main.Exec("INSERT INTO server_group(name,position) VALUES('A',1)")
	if e != nil {
		t.Fatal(e)
	}
	first, e := a.LastInsertId()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.main.Exec("DELETE FROM server_group WHERE id=?", first); e != nil {
		t.Fatal(e)
	}
	b, e := s.main.Exec("INSERT INTO server_group(name,position) VALUES('B',1)")
	if e != nil {
		t.Fatal(e)
	}
	next, e := b.LastInsertId()
	if e != nil || next <= first {
		t.Fatalf("id reused: %d after %d", next, first)
	}
	if _, e = s.main.Exec("INSERT INTO server_tag(server_id,tag) VALUES(123,'orphan')"); e == nil {
		t.Fatal("orphaned tag accepted")
	}
}

func TestS0A_4LegacySettingsMatchFreshConstraints(t *testing.T) {
	t.Run("BUG-2 legacy and fresh constraints agree", legacySettingsMatchFreshConstraints)
}

func legacySettingsMatchFreshConstraints(t *testing.T) {
	fresh := newStore(t)
	var expected string
	if err := fresh.main.QueryRow("SELECT sql FROM sqlite_schema WHERE name='setting'").Scan(&expected); err != nil {
		t.Fatal(err)
	}
	dir := privateStoreDir(t)
	db, e := openFile(filepath.Join(dir, "main.db"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec("CREATE TABLE setting(key TEXT PRIMARY KEY,value TEXT NOT NULL); INSERT INTO setting VALUES('old','true')"); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	upgraded, e := Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = upgraded.Close() })
	var actual string
	if e = upgraded.main.QueryRow("SELECT sql FROM sqlite_schema WHERE name='setting'").Scan(&actual); e != nil {
		t.Fatal(e)
	}
	if actual != expected {
		t.Fatalf("fresh and upgraded setting differ: %s vs %s", expected, actual)
	}
	for _, testDB := range []*sql.DB{fresh.main, upgraded.main} {
		for _, q := range []string{"INSERT INTO setting(key,value) VALUES(NULL,'true')", "INSERT INTO setting(key,value) VALUES('sample','not JSON')"} {
			if _, e = testDB.Exec(q); e == nil {
				t.Errorf("missing v1 constraint for %s", q)
			}
		}
	}
	if v, ok, e := upgraded.GetSetting(t.Context(), "old"); e != nil || !ok || string(v) != "true" {
		t.Fatalf("lost legacy value: %s %t %v", v, ok, e)
	}
}
func TestS0A_4RejectsUnsupportedLegacyWithoutChangingIt(t *testing.T) {
	for _, tc := range []struct{ name, extra, value string }{
		{"invalid-json", "", "invalid JSON"}, {"unknown-column", ", notes TEXT", "true"},
	} {
		t.Run("BUG-2 "+tc.name, func(t *testing.T) {
			dir := privateStoreDir(t)
			loc := filepath.Join(dir, "main.db")
			db, e := openFile(loc)
			if e != nil {
				t.Fatal(e)
			}
			schema := "CREATE TABLE setting(key TEXT PRIMARY KEY,value TEXT NOT NULL)"
			if tc.extra != "" {
				schema = "CREATE TABLE setting(key TEXT PRIMARY KEY,value TEXT NOT NULL, notes TEXT)"
			}
			if _, e = db.Exec(schema); e != nil {
				t.Fatal(e)
			}
			if _, e = db.Exec("INSERT INTO setting(key,value) VALUES('existing',?)", tc.value); e != nil {
				t.Fatal(e)
			}
			if e = db.Close(); e != nil {
				t.Fatal(e)
			}
			if s, e := Open(dir); e == nil {
				_ = s.Close()
				t.Fatal("incompatible legacy database was stamped as v1")
			}
			db, e = openFile(loc)
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { _ = db.Close() })
			var marker, other int
			var got, ddl string
			if e = db.QueryRow("PRAGMA user_version").Scan(&marker); e != nil {
				t.Fatal(e)
			}
			if e = db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name NOT IN ('setting','sqlite_sequence')").Scan(&other); e != nil {
				t.Fatal(e)
			}
			if e = db.QueryRow("SELECT sql FROM sqlite_schema WHERE type='table' AND name='setting'").Scan(&ddl); e != nil {
				t.Fatal(e)
			}
			if e = db.QueryRow("SELECT value FROM setting WHERE key='existing'").Scan(&got); e != nil {
				t.Fatal(e)
			}
			if marker != 0 || other != 0 || got != tc.value || ddl != schema {
				t.Fatalf("legacy changed: version=%d new tables=%d value=%q ddl=%q", marker, other, got, ddl)
			}
		})
	}
}
