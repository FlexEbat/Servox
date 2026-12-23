package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"servox/internal/secrets"
	"servox/internal/store"
	"strings"
	"testing"
	"time"
)

func TestS0A_3InvalidConfigCreatesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	env := map[string]string{"SERVOX_DATA_DIR": dir, "SERVOX_LISTEN": "0.0.0.0:8080"}
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"serve"}, func(k string) string { return env[k] }, &out, &errOut)
	if code != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), "SERVOX_LISTEN") {
		t.Fatalf("code %d, out %q, err %q", code, &out, &errOut)
	}
	if _, e := os.Stat(dir); !os.IsNotExist(e) {
		t.Fatalf("state created before configuration validation: %v", e)
	}
}
func TestUsageIsNotStartupFailure(t *testing.T) {
	var out bytes.Buffer
	if code := run(context.Background(), []string{"serve", "--unknown"}, func(string) string { return "" }, &out, &out); code != 2 {
		t.Fatalf("got %d", code)
	}
}

func temporaryMaster(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "master")
	if _, e := secrets.GenerateFile(path); e != nil {
		t.Fatal(e)
	}
	return path
}
func TestS1_1KeygenCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "master")
	var out, errs bytes.Buffer
	g := func(string) string { return "" }
	if rc := run(t.Context(), []string{"keygen", "--out", path}, g, &out, &errs); rc != 0 || errs.Len() != 0 || len(strings.TrimSpace(out.String())) != 8 {
		t.Fatalf("keygen status=%d, stderr=%q", rc, errs.String())
	}
	key, e := os.ReadFile(path) // #nosec G304 -- Reads only the explicit file in this test-owned temporary directory.
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(out.String(), strings.TrimSpace(string(key))) {
		t.Fatal("key printed")
	}
	if rc := run(t.Context(), []string{"keygen", "--out", path}, g, &out, &errs); rc != 1 {
		t.Fatal("existing file")
	}
	for _, args := range [][]string{{"keygen"}, {"keygen", "--bad"}, {"rekey"}, {"rekey", "--new-key-file", "a", "extra"}} {
		if rc := run(t.Context(), args, g, io.Discard, io.Discard); rc != 2 {
			t.Fatalf("%v: %d", args, rc)
		}
	}
}
func TestS1_2MissingKeyDoesNotStart(t *testing.T) {
	d := filepath.Join(t.TempDir(), "absent")
	var err bytes.Buffer
	g := func(k string) string {
		if k == "SERVOX_DATA_DIR" {
			return d
		}
		return ""
	}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if rc := run(ctx, []string{"serve"}, g, io.Discard, &err); rc != 1 || !strings.Contains(err.String(), "master key") {
		t.Fatal(rc, err.String())
	}
	if _, e := os.Stat(d); !os.IsNotExist(e) {
		t.Fatal("created data with no key")
	}
}
func TestS1_6RekeyCommandAndLiveServiceLock(t *testing.T) {
	d := filepath.Join(t.TempDir(), "state")
	a, b := temporaryMaster(t), temporaryMaster(t)
	env := map[string]string{"SERVOX_DATA_DIR": d, "SERVOX_MASTER_KEY_FILE": a}
	g := func(n string) string { return env[n] }
	k, e := secrets.ReadKeyFile(a)
	if e != nil {
		t.Fatal(e)
	}
	defer k.Wipe()
	s, e := store.ManagedOpen(d, false)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.CheckKey(t.Context(), k); e != nil {
		t.Fatal(e)
	}
	var out, errs bytes.Buffer
	args := []string{"rekey", "--new-key-file", b}
	if rc := run(t.Context(), args, g, &out, &errs); rc != 1 || !strings.Contains(errs.String(), "in use") {
		t.Fatalf("rotation against live instance: %d %q", rc, errs.String())
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	errs.Reset()
	if rc := run(t.Context(), args, g, &out, &errs); rc != 0 || !strings.Contains(out.String(), "main-before-rekey") {
		t.Fatalf("rotation: %d %q", rc, errs.String())
	}
	if rc := run(t.Context(), args, g, &out, &errs); rc != 0 || !strings.Contains(out.String(), "already") {
		t.Fatal("repeat")
	}
	if strings.Contains(out.String()+errs.String(), base64.StdEncoding.EncodeToString(k.Reveal())) {
		t.Fatal("key present in command output")
	}
}

func TestS1_3HardeningFailureStopsBeforeOpeningAFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "unused")
	var err bytes.Buffer
	rc := runProtected(t.Context(), []string{"keygen", "--out", p}, func(string) string { return "" }, io.Discard, &err, func() error { return errors.New("test-only failure") })
	if rc != 1 || !strings.Contains(err.String(), "disable process dumping") {
		t.Fatal(rc, err.String())
	}
	if _, e := os.Stat(p); !os.IsNotExist(e) {
		t.Fatal("generated key without hardening")
	}
}

type unavailableOutput struct{}

func (unavailableOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func TestS1_1ConfirmationFailureDoesNotDestroyGeneratedKey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "master")
	var err bytes.Buffer
	if rc := run(t.Context(), []string{"keygen", "--json", "--out", p}, func(string) string { return "" }, unavailableOutput{}, &err); rc != 1 || !strings.Contains(err.String(), "completed") {
		t.Fatal(rc, err.String())
	}
	k, e := secrets.ReadKeyFile(p)
	if e != nil {
		t.Fatal(e)
	}
	k.Wipe()
}
