package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestSQLiteOpenHonorsDirectoryPermissions(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode fs.FileMode
	}{{"no search", 0400}, {"no writes", 0500}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			root, e := os.OpenRoot(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer func() { _ = root.Close() }()
			original, e := root.Stat(".")
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() {
				if e := os.Chmod(dir, original.Mode().Perm()); e != nil {
					t.Error(e)
				}
			})
			if e := os.Chmod(dir, tc.mode); e != nil {
				t.Fatal(e)
			}
			// Do not assume a process UID: a CI runner may have DAC_OVERRIDE.
			probe, pe := root.OpenFile("permission-probe", os.O_CREATE|os.O_RDWR, 0600)
			if pe == nil {
				if e := probe.Close(); e != nil {
					t.Fatal(e)
				}
			} else if !errors.Is(pe, fs.ErrPermission) {
				t.Fatal(pe)
			}
			db, e := openFile(filepath.Join(dir, "main.db"))
			if pe != nil {
				if !errors.Is(e, fs.ErrPermission) {
					t.Fatalf("expected permission error, got %v", e)
				}
				return
			}
			if e != nil {
				t.Fatalf("process can create the probe but not the database: %v", e)
			}
			if e := db.Close(); e != nil {
				t.Fatal(e)
			}
		})
	}
}
