package store

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func memDB(t *testing.T) *sql.DB {
	t.Helper()
	db, e := sql.Open("sqlite", ":memory:")
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db
}
func TestReadsRefuseUnusableVersionsAndSchemas(t *testing.T) {
	for _, tc := range []struct {
		name, ddl string
		wantErr   bool
	}{
		{"missing version", metaV1, false},
		{"invalid spelling", metaV1 + "; INSERT INTO meta VALUES('schema_version','01')", true},
		{"future", metaV1 + "; INSERT INTO meta VALUES('schema_version','2')", true},
		{"disagreement", metaV1 + "; INSERT INTO meta VALUES('schema_version','0'); PRAGMA user_version=1", true},
		{"unsupported metadata", "CREATE TABLE meta(notvalue TEXT)", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := memDB(t)
			if _, e := db.Exec(tc.ddl); e != nil {
				t.Fatal(e)
			}
			v, e := readVersion(db)
			if (e != nil) != tc.wantErr || !tc.wantErr && v != 0 {
				t.Fatalf("readVersion: %d, %v", v, e)
			}
		})
	}
	db := memDB(t)
	if e := migrate(db, mainV1); e == nil {
		t.Fatal("in-memory database should refuse WAL migration")
	}
	if e := db.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e := readVersion(db); e == nil {
		t.Fatal("closed database produced a version")
	}
	if _, e := catalog(db); e == nil {
		t.Fatal("closed database produced a schema")
	}
	if _, e := expectedCatalog("invalid SQL"); e == nil {
		t.Fatal("accepted invalid expected schema")
	}
	if e := migrate(db, mainV1); e == nil {
		t.Fatal("closed database migrated")
	}
}
func TestStoreRejectsUnavailableFiles(t *testing.T) {
	dir := privateStoreDir(t)
	if _, e := openFile(filepath.Join(dir, "other.db")); e == nil {
		t.Fatal("unexpected filename accepted")
	}
	if _, e := openFile(filepath.Join(dir, "absent", "main.db")); !errors.Is(e, os.ErrNotExist) {
		t.Fatalf("missing parent: %v", e)
	}
	for _, name := range []string{"main.db", "metrics.db"} {
		t.Run(name, func(t *testing.T) {
			dir := privateStoreDir(t)
			if e := os.Mkdir(filepath.Join(dir, name), 0700); e != nil {
				t.Fatal(e)
			}
			if _, e := Open(dir); e == nil {
				t.Fatal("accepted directory as database")
			}
		})
	}
}
func TestClosedStoreReportsErrorsInsteadOfMissingRows(t *testing.T) {
	s := newStore(t)
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e := s.GetSettings(); e == nil {
		t.Fatal("unreadable settings defaulted")
	}
	if _, ok, e := s.GetSetting(t.Context(), "x"); ok || e == nil {
		t.Fatal("unreadable setting looked absent")
	}
	if _, ok, e := s.GetMeta(t.Context(), "x"); ok || e == nil {
		t.Fatal("unreadable metadata looked absent")
	}
	if ok, e := s.DeleteServerGroup(t.Context(), 1); ok || e == nil {
		t.Fatal("unavailable delete looked successful")
	}
	if _, _, e := s.ListServerGroups(t.Context(), ServerGroupFilter{}, Page{Limit: 1}); e == nil {
		t.Fatal("unavailable list looked empty")
	}
}
func TestGroupNameValidationAndMissingUpdates(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if _, e := s.CreateServerGroup(ctx, NewServerGroup{Name: " "}); e == nil {
		t.Fatal("blank group accepted")
	}
	a, e := s.CreateServerGroup(ctx, NewServerGroup{Name: "a"})
	if e != nil {
		t.Fatal(e)
	}
	_, e = s.CreateServerGroup(ctx, NewServerGroup{Name: "b"})
	if e != nil {
		t.Fatal(e)
	}
	b := "b"
	if _, ok, e := s.UpdateServerGroup(ctx, a.ID, ServerGroupPatch{Name: &b}); ok || e == nil {
		t.Fatal("duplicate update accepted")
	}
	if _, ok, e := s.UpdateServerGroup(ctx, a.ID+100, ServerGroupPatch{Name: &b}); ok || e != nil {
		t.Fatalf("missing update: %v %v", ok, e)
	}
}
