package main

import (
	"errors"
	"io"
	"io/fs"
	"testing"
	"testing/fstest"
)

type failingTree struct {
	fstest.MapFS
	fail string
}

func (f failingTree) ReadDir(name string) ([]fs.DirEntry, error) {
	if f.fail == "listing" && name == "." {
		return nil, fs.ErrPermission
	}
	return f.MapFS.ReadDir(name)
}
func (f failingTree) Lstat(name string) (fs.FileInfo, error) {
	if f.fail == "module" && name == "sub/go.mod" {
		return nil, fs.ErrPermission
	}
	return f.MapFS.Lstat(name)
}
func (f failingTree) ReadFile(name string) ([]byte, error) {
	if f.fail == "test" && name == "example_test.go" {
		return nil, fs.ErrPermission
	}
	return f.MapFS.ReadFile(name)
}
func TestS0B_1CLISurfacesReadAndSourceFailures(t *testing.T) {
	tree := fstest.MapFS{"tech.en.md": {Data: []byte(spec)}, "example_test.go": {Data: []byte("package example")}}
	tree["sub/marker"] = &fstest.MapFile{Data: []byte("fixture")}
	for _, reason := range []string{"listing", "test", "module"} {
		if e := run(failingTree{tree, reason}, nil, io.Discard); !errors.Is(e, fs.ErrPermission) {
			t.Fatalf("%s: %v", reason, e)
		}
	}
	if e := run(fstest.MapFS{"tech.en.md": {Data: []byte("not a specification")}}, nil, io.Discard); e == nil {
		t.Fatal("unreadable criteria treated as empty")
	}
}
