package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"servox/internal/audit"
	"testing"
	"time"
)

func TestS3_4CLIVerificationNeverInitializesOrMigratesStorage(t *testing.T) {
	for _, tc := range []struct {
		name  string
		bytes []byte
		want  error
	}{{"missing", nil, ErrNoAuditStore}, {"empty", []byte{}, ErrNoAuditStore}, {"foreign", []byte("not a database"), ErrOpenAudit}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "private")
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			file := filepath.Join(dir, "main.db")
			if tc.bytes != nil {
				if e := os.WriteFile(file, tc.bytes, 0600); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := VerifyExistingAudit(t.Context(), dir); !errors.Is(e, tc.want) {
				t.Fatal(e)
			}
			if _, e := os.Stat(filepath.Join(dir, "metrics.db")); !os.IsNotExist(e) {
				t.Fatal("created unrelated storage")
			}
			if tc.bytes != nil {
				d, e := os.OpenRoot(dir)
				if e != nil {
					t.Fatal(e)
				}
				defer func() { _ = d.Close() }()
				b, e := d.ReadFile("main.db")
				if e != nil || !bytes.Equal(b, tc.bytes) {
					t.Fatal("invalid source modified")
				}
			}
		})
	}
	dir := t.TempDir()
	if e := os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	} // #nosec G302 -- Isolated fixture verifies refusal of a non-private operator directory.
	if _, e := VerifyExistingAudit(t.Context(), dir); !errors.Is(e, ErrOpenAudit) {
		t.Fatal(e)
	}
	d := filepath.Join(t.TempDir(), "state")
	s, e := ManagedOpen(d, false)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AppendAudit(t.Context(), audit.Record{Action: "fixture", ActorType: "system", At: time.Now().Format(time.RFC3339Nano), Result: "ok"}); e != nil {
		t.Fatal(e)
	}
	v, e := VerifyExistingAudit(t.Context(), d)
	if e != nil || !v.OK || v.OKThrough != 1 {
		t.Fatal("committed WAL entry missing", v, e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(filepath.Join(d, "metrics.db")); e != nil {
		t.Fatal(e)
	}
	v, e = VerifyExistingAudit(t.Context(), d)
	if e != nil || !v.OK || v.OKThrough != 1 {
		t.Fatal(v, e)
	}
	if _, e = os.Stat(filepath.Join(d, "metrics.db")); !os.IsNotExist(e) {
		t.Fatal("read-only verifier created a second DB")
	}
}
