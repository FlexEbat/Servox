package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"servox/internal/audit"
	"servox/internal/auth"
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/internal/store/testdb"
	"strings"
	"testing"
	"time"
)

func TestS3_4AuditVerifierAndLocalRecoveryCLI(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{27}, 32))
	env := map[string]string{"SERVOX_DATA_DIR": dir, "SERVOX_MASTER_KEY": key}
	get := func(k string) string { return env[k] }
	ctx := t.Context()
	check := func(expected int, want string, args ...string) {
		t.Helper()
		var out, logs bytes.Buffer
		code := run(ctx, args, get, &out, &logs)
		both := out.String() + logs.String()
		if code != expected || !strings.Contains(both, want) || strings.Contains(both, key) {
			t.Fatalf("command %s: unexpected status %d or diagnostic", args[0], code)
		}
	}
	check(2, "audit", "audit", "other")
	check(1, "existing private storage", "audit", "verify")
	if _, e := os.Stat(dir); !os.IsNotExist(e) {
		t.Fatal("read-only verifier created a directory")
	}
	env["SERVOX_DATA_DIR"] = "relative"
	check(1, "cannot locate private storage", "audit", "verify")
	env["SERVOX_DATA_DIR"] = dir
	check(0, "temporary_password", "admin", "create", "fixture-admin", "--json")
	check(0, "enable-local-login", "admin", "enable-local-login")
	check(0, "through event 2", "audit", "verify")
	if rc := run(ctx, []string{"audit", "verify"}, get, unavailableOutput{}, io.Discard); rc != 1 {
		t.Fatal("write refusal not reported")
	}
	s, e := store.ManagedOpen(dir, true)
	if e != nil {
		t.Fatal(e)
	}
	check(1, "cannot open private storage", "audit", "verify")
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	db, e := store.ManagedOpen(dir, false)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = db.Close() }()
	setTip := func(value string) {
		t.Helper()
		if e := db.AuthTransaction(ctx, func(tx *store.AuthTx) error {
			return tx.SetMeta("audit.tip", value)
		}); e != nil {
			t.Fatal(e)
		}
	}
	setTip(`{"id":1,"hash":"` + audit.Genesis + `"}`)
	check(1, "broken at event 2 (verified through 1)", "audit", "verify")
	setTip("invalid fixture metadata")
	check(1, "cannot verify audit chain", "audit", "verify")
}

type maintenanceSignal struct{ ch chan struct{} }

func (m maintenanceSignal) Write(p []byte) (int, error) {
	select {
	case m.ch <- struct{}{}:
	default:
	}
	return len(p), nil
}
func TestS3_4AuditRetentionStopsWithService(t *testing.T) {
	s, e := store.ManagedOpen(filepath.Join(t.TempDir(), "private"), false)
	if e != nil {
		t.Fatal(e)
	}
	key := secrets.New(make([]byte, 32))
	defer key.Wipe()
	svc := auth.New(s, key)
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	notify := maintenanceSignal{make(chan struct{}, 2)}
	done := make(chan struct{})
	go func() {
		auditMaintenance(ctx, svc, slog.New(slog.NewTextHandler(notify, nil)), time.Millisecond)
		close(done)
	}()
	for range 2 {
		select {
		case <-notify.ch:
		case <-ctx.Done():
			t.Fatal("maintenance did not retry")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("maintenance did not stop")
	}
}

func TestS3_2LocalAdminReportsUnavailableAudit(t *testing.T) {
	dir, fault := testdb.Temp(t)
	material := base64.StdEncoding.EncodeToString(make([]byte, 32))
	get := func(k string) string {
		switch k {
		case "SERVOX_DATA_DIR":
			return dir
		case "SERVOX_MASTER_KEY":
			return material
		}
		return ""
	}
	if run(t.Context(), []string{"admin", "create", "fixture-admin", "--json"}, get, io.Discard, io.Discard) != 0 {
		t.Fatal("missing local setup")
	}
	if e := fault("audit-write"); e != nil {
		t.Fatal(e)
	}
	var out bytes.Buffer
	if run(t.Context(), []string{"admin", "unlock", "absent"}, get, io.Discard, &out) != 1 || !strings.Contains(out.String(), "cannot record local administration failure") || strings.Contains(out.String(), material) {
		t.Fatal("failed audit was not reported safely")
	}
}
