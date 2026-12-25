// Package testdb supplies isolated database fixtures for cross-package tests.
// It is not imported by the application. Neither an arbitrary path nor SQL
// can be supplied by a caller.
package testdb

import (
	"database/sql"
	"errors"
	_ "modernc.org/sqlite"
	"path/filepath"
	"testing"
)

var refusal = map[string]string{
	"candidate-clear":            "CREATE TRIGGER refusal BEFORE UPDATE OF proof_outcome ON server_credential_candidate WHEN NEW.proof_outcome='' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"candidate-final-projection": "CREATE TRIGGER refusal AFTER UPDATE OF updated_at ON server WHEN EXISTS(SELECT 1 FROM server_credential_candidate WHERE server_id=NEW.id AND proof_outcome='verified') BEGIN UPDATE server_credential_candidate SET binding='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' WHERE server_id=NEW.id; END",
	"candidate-proof-write":      "CREATE TRIGGER refusal BEFORE UPDATE OF proof_outcome ON server_credential_candidate WHEN NEW.proof_outcome<>'' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"finish-claimed-flow":        "CREATE TRIGGER refusal BEFORE DELETE ON meta WHEN OLD.key GLOB 'oidc.flow.claimed.*' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"bulk-audit-second":          "CREATE TRIGGER refusal BEFORE INSERT ON audit_event WHEN NEW.action='server.maintenance_bulk' AND NEW.server_id=2 BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"audit-write":                "CREATE TRIGGER refusal BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"create-user":                "CREATE TRIGGER refusal BEFORE INSERT ON user BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"save-login":                 "CREATE TRIGGER refusal BEFORE UPDATE OF last_login_at ON user BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"issue-session":              "CREATE TRIGGER refusal BEFORE INSERT ON session BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"save-provider":              "CREATE TRIGGER refusal BEFORE INSERT ON setting WHEN NEW.key='oidc' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"touch-session":              "CREATE TRIGGER refusal BEFORE UPDATE OF last_seen_at ON session BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"proof-draft-created":        "UPDATE server_credential SET created_at='2030-01-01T00:00:00.000000000Z'",
	"proof-observation-write":    "CREATE TRIGGER refusal BEFORE INSERT ON meta WHEN NEW.key GLOB 'inventory.service-proof.*' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"facts-observation-write":    "CREATE TRIGGER refusal BEFORE INSERT ON meta WHEN NEW.key GLOB 'inventory.facts.*' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"access-observation-write":   "CREATE TRIGGER refusal BEFORE INSERT ON meta WHEN NEW.key GLOB 'inventory.access.*' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"server-state-write":         "CREATE TRIGGER refusal BEFORE UPDATE OF status ON server BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"read-hostkey-denies":        "DROP TABLE setting",
	"read-service-key-card":      "DROP TABLE server",
	"elevate-session":            "CREATE TRIGGER refusal BEFORE UPDATE OF step_up_until ON session BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"purge-pre":                  "CREATE TRIGGER refusal BEFORE DELETE ON meta WHEN OLD.key GLOB 'pre:*' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"issue-pre":                  "CREATE TRIGGER refusal BEFORE INSERT ON meta WHEN NEW.key GLOB 'pre:*' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"retire-session":             "CREATE TRIGGER refusal BEFORE DELETE ON session BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"purge-logins":               "CREATE TRIGGER refusal BEFORE DELETE ON login_attempt BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"record-attempt":             "CREATE TRIGGER refusal BEFORE INSERT ON login_attempt BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
	"malformed-on-enroll":        "CREATE TRIGGER refusal AFTER UPDATE OF totp_enabled ON user WHEN NEW.totp_enabled=1 AND NEW.auth_source='oidc' BEGIN UPDATE setting SET value='true' WHERE key='oidc'; END",
	"bad-local-user":             "UPDATE user SET locked_until='malformed fixture date' WHERE auth_source='local'",
	"bad-oidc-user":              "UPDATE user SET locked_until='malformed fixture date' WHERE auth_source='oidc'",
	"bad-session":                "UPDATE session SET created_at='malformed fixture date' WHERE user_id IN (SELECT id FROM user WHERE auth_source='oidc')",
	"bad-token-time":             "UPDATE api_token SET last_used_at='malformed fixture date'",
}

func Temp(t testing.TB) (dir string, apply func(string) error) {
	dir = filepath.Join(t.TempDir(), "state")
	return dir, func(mode string) error {
		q, ok := refusal[mode]
		if !ok {
			return errors.New("unknown fixture mode")
		}
		// The driver is registered at initialization and the path comes only from t.TempDir.
		db, _ := sql.Open("sqlite", filepath.Join(dir, "main.db"))
		defer func() { _ = db.Close() }()
		_, e := db.Exec(q)
		return e
	}
}
