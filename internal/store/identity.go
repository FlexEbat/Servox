package store

import (
	"encoding/json"
	"servox/internal/validate"
	"time"
)

const OIDCSecretPurpose = "oidc.client_secret_enc" // #nosec G101 -- Domain-separation label, not a credential.

func (t *AuthTx) SetSettingJSON(k string, v json.RawMessage) error { return t.PutSetting(t.ctx, k, v) }

// HasVerifiedOIDCAdminExcept checks recorded full verification in the current
// provider generation against the live account, in the caller's transaction.
// Older format-1 records contain exactly one verified administrator.
func (t *AuthTx) HasVerifiedOIDCAdminExcept(excluded int64) (bool, error) {
	var ok bool
	e := t.db.QueryRowContext(t.ctx, `SELECT EXISTS(
		SELECT 1 FROM setting s, json_each(COALESCE(json_extract(s.value,'$.verified_admins'),json_array(json_extract(s.value,'$.verified_admin')))) a
		JOIN user u ON u.id=a.value
		WHERE s.key='oidc' AND json_extract(s.value,'$.format')=1 AND json_extract(s.value,'$.generation')<>''
		AND json_extract(s.value,'$.verified')=1 AND json_extract(s.value,'$.config.enabled')=1
		AND a.type='integer' AND u.id<>? AND u.auth_source='oidc' AND u.role='admin' AND u.disabled=0
		AND u.oidc_issuer=json_extract(s.value,'$.config.issuer'))`, excluded).Scan(&ok)
	return ok, e
}
func (t *AuthTx) OIDCIdentity(id int64) (string, string, error) {
	var i, s string
	e := t.db.QueryRowContext(t.ctx, "SELECT oidc_issuer,oidc_subject FROM user WHERE id=?", id).Scan(&i, &s)
	return i, s, e
}
func (t *AuthTx) UserByOIDC(issuer, sub string) (User, bool, error) {
	return scanUser(t.db.QueryRowContext(t.ctx, findOIDCUser, issuer, sub))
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

// ClaimFlow prevents replay before contacting the provider, while keeping
// an in-flight exchange revocable until identity and session issuance commit.
func (t *AuthTx) ClaimFlow(key string, now int64) (bool, error) {
	return t.changed("UPDATE meta SET key=? WHERE key=? AND CAST(value AS INTEGER)>?", "oidc.flow.claimed."+key, "oidc.flow."+key, now)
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
