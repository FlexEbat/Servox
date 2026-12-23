package testutil

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type invalidDir struct {
	testing.TB
	path string
}

func (d invalidDir) TempDir() string { return d.path }
func (d invalidDir) Fatal(v ...any)  { panic(fmt.Sprint(v...)) }
func TestStorageHelperStopsWhenSetupFails(t *testing.T) {
	f := filepath.Join(t.TempDir(), "regular")
	if e := os.WriteFile(f, []byte("occupied"), 0600); e != nil {
		t.Fatal(e)
	}
	defer func() {
		v := recover()
		s, ok := v.(string)
		if !ok || !strings.Contains(s, "regular") {
			t.Fatalf("expected the setup error, got %v", v)
		}
	}()
	Storage(invalidDir{t, f})
}
