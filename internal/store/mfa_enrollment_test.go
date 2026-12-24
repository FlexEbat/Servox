package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOwnerMFAEnrollmentRejectsUninitializedDatabases(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"main.db", "metrics.db"} {
		db, e := openFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal(e)
		}
		if _, e = db.Exec("CREATE TABLE fixture(id INTEGER)"); e != nil {
			t.Fatal(e)
		}
		if e = db.Close(); e != nil {
			t.Fatal(e)
		}
	}
	if db, e := OpenExisting(dir); e == nil {
		_ = db.Close()
		t.Fatal("uninitialized database accepted")
	}
	db, e := connectFile(filepath.Join(dir, "main.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = db.Close() }()
	var n int
	if e = db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name='meta'").Scan(&n); e != nil || n != 0 {
		t.Fatal("policy command migrated uninitialized data", e)
	}
}
