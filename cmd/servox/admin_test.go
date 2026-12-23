package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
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
