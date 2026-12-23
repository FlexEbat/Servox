package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
)

func TestS0B_3CommitMessages(t *testing.T) {
	for _, tc := range []struct {
		v  string
		ok bool
	}{
		{"feat(servers): add group filter", true}, {"Merge branch 'x'", true}, {`Revert "fix(web): handle empty state"`, true}, {"docs(api): document IPv6\r\n\r\nExplain why.", true}, {"test(data): " + strings.Repeat("a", 50), true},
		{"perf(api): add response", false}, {"fix: add filter", false}, {"feat(x): Add filter", false}, {"feat(x): add filter.", false}, {"fix(x): " + strings.Repeat("a", 51), false}, {"", false}, {"fix(Upper): change", false}, {"feat(x): add ", false}, {"Merge ", false}, {`Revert ""`, false},
	} {
		if err := Validate(tc.v); (err == nil) != tc.ok {
			t.Errorf("%q: %v", tc.v, err)
		}
	}
}
func TestS0B_3CommitCommandInputs(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "COMMIT_EDITMSG")
	if e := os.WriteFile(f, []byte("chore(ci): pin checks"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := run([]string{f}, nil); e != nil {
		t.Fatal(e)
	}
	if e := run(nil, strings.NewReader("fix(test): cover range")); e != nil {
		t.Fatal(e)
	}
	for _, e := range []error{run([]string{filepath.Join(dir, "absent", "COMMIT_EDITMSG")}, nil), run([]string{"a", "b"}, nil), run([]string{filepath.Join(dir, "missing")}, nil), run(nil, iotest.ErrReader(errors.New("read error"))), run(nil, strings.NewReader(strings.Repeat("x", 1<<20+1)))} {
		if e == nil {
			t.Fatal("expected input error")
		}
	}
}
