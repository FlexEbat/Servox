package main

import (
	"errors"
	"io/fs"
	"os"
	"testing"
)

func TestWalkerStopsOnAnUnreadableSource(t *testing.T) {
	t.Chdir(t.TempDir())
	if e := inspectTree("absent"); !errors.Is(e, fs.ErrNotExist) {
		t.Fatalf("missing root: %v", e)
	}
	if e := run(); !errors.Is(e, fs.ErrNotExist) {
		t.Fatalf("missing source directory: %v", e)
	}
	if e := os.Mkdir("cmd", 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("absent.go", "cmd/broken.go"); e != nil {
		t.Fatal(e)
	}
	if e := run(); !errors.Is(e, fs.ErrNotExist) {
		t.Fatalf("dangling source: %v", e)
	}
}
func TestNonconstantParenthesizedSQLIsFlagged(t *testing.T) {
	src := []byte(`package example
import "database/sql"
func F(db *sql.DB,p struct{Name string}){db.Query("SELECT "+(p.Name))}
`)
	issues, e := inspectFile("internal/store/example.go", src)
	if e != nil || len(issues) != 1 {
		t.Fatal(issues, e)
	}
}
