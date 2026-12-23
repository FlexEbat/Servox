package store

import (
	"errors"
	"os"
	"testing"
)

type fileBoundary struct {
	*os.Root
	statErr, openErr error
	returned         *os.File
}

func (d fileBoundary) Lstat(s string) (os.FileInfo, error) {
	if d.statErr != nil {
		return nil, d.statErr
	}
	return d.Root.Lstat(s)
}
func (d fileBoundary) OpenFile(n string, flags int, mode os.FileMode) (*os.File, error) {
	if d.openErr != nil {
		return nil, d.openErr
	}
	if d.returned != nil {
		return d.returned, nil
	}
	return d.Root.OpenFile(n, flags, mode)
}
func TestDatabaseFilePreparationPropagatesEachOSFailure(t *testing.T) {
	root, e := os.OpenRoot(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = root.Close() }()
	for _, d := range []fileBoundary{{Root: root, statErr: os.ErrPermission}, {Root: root, openErr: os.ErrPermission}} {
		if e := prepareDatabaseFile(d, "main.db"); !errors.Is(e, os.ErrPermission) {
			t.Fatalf("expected permission error, got %v", e)
		}
		if _, e := root.Lstat("main.db"); !errors.Is(e, os.ErrNotExist) {
			t.Fatalf("published a file after failure: %v", e)
		}
	}
	f, e := root.OpenFile("fixture", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	if e := prepareDatabaseFile(fileBoundary{Root: root, returned: f}, "main.db"); !errors.Is(e, os.ErrClosed) {
		t.Fatalf("did not preserve the file close error: %v", e)
	}
}
