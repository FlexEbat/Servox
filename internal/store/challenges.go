package store

import (
	"encoding/json"
	"errors"
	"strconv"
	"time"
)

// A pre-session is short-lived metadata, not a fully authenticated session.
// Its lookup key is already a SHA-256 digest; no raw bearer is ever persisted.
type PreSession struct {
	OIDCGeneration, StepSession string
	UserID                      int64
	Binding                     string
	Expires                     int64
	Attempts                    int
}

func (t *AuthTx) PutPre(hash string, p PreSession) error {
	v, _ := json.Marshal(p)
	return t.SetMeta("pre:"+hash, string(v))
}
func (t *AuthTx) GetPre(hash string) (PreSession, bool, error) {
	var p PreSession
	v, e := t.Meta("pre:" + hash)
	if e != nil || v == "" {
		return p, false, e
	}
	e = json.Unmarshal([]byte(v), &p)
	return p, e == nil, e
}
func (t *AuthTx) DeletePre(hash string) error {
	return t.exec("DELETE FROM meta WHERE key=?", "pre:"+hash)
}
func (t *AuthTx) PurgePre(now time.Time) error {
	return t.exec("DELETE FROM meta WHERE key GLOB 'pre:*' AND json_extract(value,'$.Expires')<=?", now.Unix())
}
func (t *AuthTx) InvalidatePre(id int64) error {
	return t.exec("DELETE FROM meta WHERE key GLOB 'pre:*' AND json_extract(value,'$.UserID')=?", id)
}
func (t *AuthTx) HasRecoveryCodes() (bool, error) {
	var b bool
	e := t.db.QueryRowContext(t.ctx, "SELECT EXISTS(SELECT 1 FROM recovery_code)").Scan(&b)
	return b, e
}

// SetMFAEnrollment changes only enrollment, never installed factors, recovery
// material or tokens. The caller must commit the accompanying audit in this transaction.
func (t *AuthTx) SetMFAEnrollment(required bool) (bool, error) {
	const setting = "auth.require_2fa"
	previous, e := t.Setting(setting)
	if e != nil {
		return false, e
	}
	if previous != "true" && previous != "false" {
		return false, errors.New("invalid stored MFA enrollment policy")
	}
	next := strconv.FormatBool(required)
	if next == previous {
		return false, nil
	}
	if e = t.SetSettingJSON(setting, json.RawMessage(next)); e != nil {
		return false, e
	}
	if e = t.exec("DELETE FROM session"); e != nil {
		return false, e
	}
	// Account-wide factor attempt windows also use pre: but have an empty binding.
	// Keep them and login lockouts; retire browser challenges and OIDC flows,
	// including callbacks claimed before a provider network exchange.
	e = t.exec("DELETE FROM meta WHERE key GLOB 'oidc.flow.*' OR (key GLOB 'pre:*' AND json_extract(value,'$.Binding') IS NOT '')")
	return e == nil, e
}
