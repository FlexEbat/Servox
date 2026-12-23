package store

import (
	"encoding/json"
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
