package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

type Settings map[string]json.RawMessage

var defaultSettings = map[string]string{
	"retention.jobs_days": "90", "retention.job_output_days": "30", "retention.audit_days": "365", "retention.alerts_days": "180", "retention.metrics_raw_hours": "48", "retention.metrics_rollup_days": "30", "retention.metrics_other_days": "7", "monitor.max_db_gib": "10", "ssh.jump_enabled": "false", "ssh.deny_cidrs": `["169.254.169.254/32","0.0.0.0/32"]`, "retention.terminal_rec_days": "30", "session.idle_minutes": "60", "session.absolute_hours": "12", "auth.require_2fa": "true", "auth.local_login_enabled": "true", "permissions.operator_terminal": "true", "permissions.operator_adhoc": "true", "terminal.recording": "false", "terminal.idle_minutes": "30", "monitor.scrape_interval_seconds": "60", "monitor.checks_interval_minutes": "15", "ssh.key_rotation_days": "90", "ansible.sandbox_max_runs": "2", "automation.enabled": "true", "oidc": "{}",
}

func (s *Store) GetSettings() (Settings, error) {
	result := make(Settings, len(defaultSettings))
	for k, v := range defaultSettings {
		result[k] = json.RawMessage(v)
	}
	rows, e := s.main.Query("SELECT key,value FROM setting")
	if e != nil {
		return nil, e
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var k, v string
		if e := rows.Scan(&k, &v); e != nil {
			return nil, e
		}
		if !json.Valid([]byte(v)) {
			return nil, errors.New("invalid setting JSON in storage")
		}
		result[k] = json.RawMessage(v)
	}
	return result, rows.Err()
}
func getMeta(ctx context.Context, q querier, key string) (string, bool, error) {
	var v string
	e := q.QueryRowContext(ctx, "SELECT value FROM meta WHERE key=?", key).Scan(&v)
	if errors.Is(e, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, e == nil, e
}
func putMeta(ctx context.Context, q querier, key, value string) error {
	if key == "schema_version" {
		return errors.New("schema version is managed by migrations")
	}
	_, e := q.ExecContext(ctx, "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value)
	return e
}
func (s *Store) GetMeta(ctx context.Context, key string) (string, bool, error) {
	return getMeta(ctx, s.main, key)
}
func (s *Store) PutMeta(ctx context.Context, key, value string) error {
	return putMeta(ctx, s.main, key, value)
}
func (t *Tx) GetMeta(ctx context.Context, key string) (string, bool, error) {
	return getMeta(ctx, t.db, key)
}
func (t *Tx) PutMeta(ctx context.Context, key, value string) error {
	return putMeta(ctx, t.db, key, value)
}
