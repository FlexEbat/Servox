package store

import (
	"encoding/json"
	"servox/internal/validate"
	"time"
)

const OIDCSecretPurpose = "oidc.client_secret_enc" // #nosec G101 -- Domain-separation label, not a credential.

func (t *AuthTx) SetSettingJSON(k string, v json.RawMessage) error { return t.PutSetting(t.ctx, k, v) }
func (t *AuthTx) CountOIDCAdmins(issuer string) (int, error) {
	var n int
	e := t.db.QueryRowContext(t.ctx, "SELECT count(*) FROM user WHERE oidc_issuer=? AND auth_source='oidc' AND role='admin' AND disabled=0", issuer).Scan(&n)
	return n, e
}
func (t *AuthTx) ActiveOIDCAdmin(id int64, issuer string) (bool, error) {
	var ok bool
	e := t.db.QueryRowContext(t.ctx, "SELECT EXISTS(SELECT 1 FROM user WHERE id=? AND auth_source='oidc' AND oidc_issuer=? AND role='admin' AND disabled=0)", id, issuer).Scan(&ok)
	return ok, e
}
func (t *AuthTx) OIDCIdentity(id int64) (string, string, error) {
	var i, s string
	e := t.db.QueryRowContext(t.ctx, "SELECT oidc_issuer,oidc_subject FROM user WHERE id=?", id).Scan(&i, &s)
	return i, s, e
}
func (t *AuthTx) UserByOIDC(issuer, sub string) (User, bool, error) {
	return scanUser(t.db.QueryRowContext(t.ctx, "SELECT "+userFields+" FROM user WHERE auth_source='oidc' AND oidc_issuer=? AND oidc_subject=?", issuer, sub))
}
func (t *AuthTx) CreateOIDC(in validate.UserInput, role Role, issuer, sub string, now time.Time) (User, error) {
	u, e := t.CreateUser(NewUser{Profile: in, Role: role}, now)
	if e != nil {
		return u, e
	}
	e = t.exec("UPDATE user SET auth_source='oidc',oidc_issuer=?,oidc_subject=? WHERE id=?", issuer, sub, u.ID)
	u.AuthSource = "oidc"
	return u, e
}
func (t *AuthTx) InvalidateOIDC(now time.Time) error {
	if e := t.exec("DELETE FROM session WHERE user_id IN (SELECT id FROM user WHERE auth_source='oidc')"); e != nil {
		return e
	}
	if e := t.exec("DELETE FROM meta WHERE key GLOB 'pre:*' AND json_extract(value,'$.UserID') IN (SELECT id FROM user WHERE auth_source='oidc')"); e != nil {
		return e
	}
	return t.exec("UPDATE api_token SET revoked_at=? WHERE revoked_at='' AND user_id IN (SELECT id FROM user WHERE auth_source='oidc')", stamp(now))
}
func (t *AuthTx) ReserveFlow(key string, expires, now int64) error {
	if e := t.exec("DELETE FROM meta WHERE key GLOB 'oidc.flow.*' AND CAST(value AS INTEGER)<=?", now); e != nil {
		return e
	}
	return t.exec("INSERT INTO meta(key,value) VALUES(?,?)", "oidc.flow."+key, expires)
}
func (t *AuthTx) ConsumeFlow(key string, now int64) (bool, error) {
	return t.changed("DELETE FROM meta WHERE key=? AND CAST(value AS INTEGER)>?", "oidc.flow."+key, now)
}

func (t *AuthTx) RevokeIdentity(id int64, now time.Time) error {
	if e := t.DeleteSessionsByUser(id, ""); e != nil {
		return e
	}
	if e := t.InvalidatePre(id); e != nil {
		return e
	}
	return t.exec("UPDATE api_token SET revoked_at=? WHERE user_id=? AND revoked_at=''", stamp(now), id)
}
