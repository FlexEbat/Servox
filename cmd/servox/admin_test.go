package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"servox/internal/secrets"
	"servox/internal/store"
	"strings"
	"testing"
)

func TestS2_11AdminCLIRealPrivateDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	env := map[string]string{"SERVOX_DATA_DIR": dir, "SERVOX_MASTER_KEY": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{32}, 32))}
	get := func(k string) string { return env[k] }
	call := func(args ...string) (int, string, string) {
		var out, err bytes.Buffer
		code := run(t.Context(), args, get, &out, &err)
		return code, out.String(), err.String()
	}
	for _, args := range [][]string{{"admin"}, {"admin", "wipe", "sample"}, {"admin", "create", "--bad", "name"}, {"admin", "--json", "create", "name", "--json"}} {
		if rc, _, _ := call(args...); rc != 2 {
			t.Fatal(rc)
		}
	}
	rc, out, logs := call("admin", "create", "fixture-admin", "--json")
	var result struct {
		Temporary string `json:"temporary_password"`
	}
	if e := json.Unmarshal([]byte(out), &result); rc != 0 || e != nil || len(result.Temporary) < 12 || strings.Contains(logs, result.Temporary) {
		t.Fatal("private CLI generation result")
	}
	if rc, out, log := call("admin", "reset-password", "fixture-admin"); rc != 0 || !strings.HasPrefix(out, "Temporary password for fixture-admin: ") || strings.Contains(log, strings.TrimSpace(strings.TrimPrefix(out, "Temporary password for fixture-admin: "))) {
		t.Fatal("human-readable password receipt")
	}
	for _, op := range []string{"reset-password", "unlock", "disable-2fa"} {
		if rc, _, logs := call("admin", op, "fixture-admin"); rc != 0 || !strings.Contains(logs, op) {
			t.Fatal(rc, logs)
		}
	}
	if rc, _, _ := call("admin", "unlock", "unknown"); rc != 1 {
		t.Fatal(rc)
	}
	if rc := run(t.Context(), []string{"admin", "reset-password", "fixture-admin"}, get, unavailableOutput{}, io.Discard); rc != 1 {
		t.Fatal("output failure")
	}
	env["SERVOX_MASTER_KEY"] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	if rc, _, _ := call("admin", "unlock", "fixture-admin"); rc != 1 {
		t.Fatal("wrong master accepted")
	}
	delete(env, "SERVOX_MASTER_KEY")
	if rc, _, _ := call("admin", "unlock", "fixture-admin"); rc != 1 {
		t.Fatal("missing master accepted")
	}
	env["SERVOX_MASTER_KEY"] = base64.StdEncoding.EncodeToString(make([]byte, 32))
	env["SERVOX_DATA_DIR"] = "relative"
	if rc, _, _ := call("admin", "unlock", "fixture-admin"); rc != 1 {
		t.Fatal("invalid data path")
	}
	env["SERVOX_DATA_DIR"] = dir
	if e := os.Chmod(dir, 0755); e != nil { // #nosec G302 -- This disposable fixture verifies refusal of a non-private directory, not access to an operator directory.
		t.Fatal(e)
	}
	if rc, _, _ := call("admin", "unlock", "fixture-admin"); rc != 1 {
		t.Fatal("public directory accepted")
	}
}

func TestS2_11AdminReportsFallbackWithoutTheKey(t *testing.T) {
	t.Run("BUG-30: warn for environment-only key and keep JSON and key file clean", func(t *testing.T) {
		d := t.TempDir()
		dir := filepath.Join(d, "state")
		material := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{25}, 32))
		file := filepath.Join(d, "master.key")
		if e := os.WriteFile(file, []byte(material), 0600); e != nil {
			t.Fatal(e)
		}
		env := map[string]string{"SERVOX_DATA_DIR": dir, "SERVOX_MASTER_KEY": material}
		get := func(k string) string { return env[k] }
		for i, op := range []string{"create", "unlock"} {
			if i == 1 {
				env["SERVOX_MASTER_KEY_FILE"] = file
			}
			var out, logs bytes.Buffer
			if rc := run(t.Context(), []string{"admin", op, "fixture", "--json"}, get, &out, &logs); rc != 0 {
				t.Fatal("local command failed", rc)
			}
			if (strings.Contains(logs.String(), "SERVOX_MASTER_KEY") && strings.Contains(strings.ToLower(logs.String()), "warn")) != (i == 0) {
				t.Fatal("wrong fallback warning")
			}
			if strings.Contains(out.String(), material) || strings.Contains(logs.String(), material) || strings.Contains(out.String(), "warning") {
				t.Fatal("secret or warning delivered in wrong stream")
			}
			if i == 0 && !json.Valid(out.Bytes()) {
				t.Fatal("human warning corrupted JSON")
			}
		}
	})
}

func TestMFAEnrollmentOwnerCLI(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	key := secrets.New(bytes.Repeat([]byte{27}, 32))
	defer key.Wipe()
	env := map[string]string{"SERVOX_DATA_DIR": dir, "SERVOX_MASTER_KEY": base64.StdEncoding.EncodeToString(key.Reveal())}
	get := func(k string) string { return env[k] }
	check := func(want int, args ...string) {
		t.Helper()
		var out, logs bytes.Buffer
		rc := run(t.Context(), args, get, &out, &logs)
		if rc != want {
			t.Fatalf("want exit %d, got %d: %s", want, rc, logs.String())
		}
		if rc == 0 && args[1] == "mfa-enrollment" && (out.Len() != 0 || !strings.Contains(logs.String(), "mfa-enrollment-"+args[2])) {
			t.Fatal("owner receipt")
		}
		if strings.Contains(logs.String(), env["SERVOX_MASTER_KEY"]) {
			t.Fatal("secret in log")
		}
	}
	for _, mode := range []string{"off", "yes", "Optional", " optional", ""} {
		check(2, "admin", "mfa-enrollment", mode)
	}
	check(2, "admin", "mfa-enrollment")
	check(2, "admin", "mfa-enrollment", "optional", "extra")
	check(1, "admin", "mfa-enrollment", "optional")
	if _, e := os.Stat(dir); !os.IsNotExist(e) {
		t.Fatal("missing directory was bootstrapped")
	}
	db, e := store.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	check(1, "admin", "mfa-enrollment", "optional")
	db, e = store.OpenExisting(dir)
	if e != nil {
		t.Fatal(e)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := db.VerifyKey(canceled, key); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled key read", err)
	}
	if err := db.VerifyKey(t.Context(), key); !errors.Is(err, store.ErrWrongKey) {
		t.Fatal("missing verifier was initialized", err)
	}
	if e = os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	} // #nosec G302 -- Test-only directory checks owner/mode again before key verification.
	if err := db.VerifyKey(t.Context(), key); err == nil {
		t.Fatal("directory permissions changed after open")
	}
	if e = os.Chmod(dir, 0700); e != nil { // #nosec G302 -- Restore the disposable directory to the required private, owner-traversable mode.
		t.Fatal(e)
	}
	if e = db.CheckKey(t.Context(), key); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	check(1, "admin", "mfa-enrollment", "optional") // no active administrator
	check(0, "admin", "create", "fixture-policy")
	original := env["SERVOX_MASTER_KEY"]
	env["SERVOX_MASTER_KEY"] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{28}, 32))
	check(1, "admin", "mfa-enrollment", "optional")
	env["SERVOX_MASTER_KEY"] = original
	if e = os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	} // #nosec G302 -- Synthetic fixture must be rejected when it is not private.
	check(1, "admin", "mfa-enrollment", "optional")
	if e = os.Chmod(dir, 0700); e != nil { // #nosec G302 -- Restore the disposable directory to the required private, owner-traversable mode.
		t.Fatal(e)
	}
	for _, mode := range []string{"required", "optional", "required"} {
		check(0, "admin", "mfa-enrollment", mode)
		db, e = store.OpenExisting(dir)
		if e != nil {
			t.Fatal(e)
		}
		e = db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
			val, e := tx.Setting("auth.require_2fa")
			if (val == "true") != (mode == "required") {
				t.Fatal("policy not applied")
			}
			return e
		})
		if e != nil {
			t.Fatal(e)
		}
		if e = db.Close(); e != nil {
			t.Fatal(e)
		}
	}
}
