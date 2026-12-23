package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSourceWalkReportsParserAndRuleFailures(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for _, n := range []string{"internal", "scripts", "web", "cmd", "web/dist", "web/node_modules"} {
		if e := os.MkdirAll(n, 0700); e != nil {
			t.Fatal(e)
		}
	}
	write := func(name, src string) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(dir, name), []byte(src), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("web/dist/sample.go", "not Go")
	write("web/node_modules/sample.go", "not Go")
	write("cmd/doc.txt", "documentation")
	write("internal/sample.go", "package example\nconst Value=1\n")
	if e := run(); e != nil {
		t.Fatal(e)
	}
	write("internal/sample.go", "not Go")
	if e := run(); e == nil {
		t.Fatal("accepted invalid syntax")
	}
	write("internal/sample.go", "package example\n// TO"+"DO finish this\nconst Value=1\n")
	if e := run(); e == nil || !strings.Contains(e.Error(), "unfinished") {
		t.Fatalf("got %v", e)
	}
}
