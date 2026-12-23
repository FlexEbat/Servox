package store

import (
	"database/sql"
	"encoding/json"
	"errors"
)

type APIToken struct {
	ID         int64    `json:"id,string"`
	UserID     int64    `json:"user_id,string"`
	Name       string   `json:"name"`
	Prefix     string   `json:"prefix"`
	Role       Role     `json:"role"`
	Allow      []string `json:"ip_allowlist"`
	ExpiresAt  string   `json:"expires_at"`
	LastUsedAt string   `json:"last_used_at"`
	RevokedAt  string   `json:"revoked_at"`
	CreatedAt  string   `json:"created_at"`
}

const tokenCols = "id,user_id,name,prefix,role,ip_allowlist,expires_at,last_used_at,revoked_at,created_at" // #nosec G101 -- Public SQL column names, never a secret.

var ErrTokenName = errors.New("token name is already in use")

func tokenRow(row scanner) (APIToken, bool, error) {
	var t APIToken
	var list string
	e := row.Scan(&t.ID, &t.UserID, &t.Name, &t.Prefix, &t.Role, &list, &t.ExpiresAt, &t.LastUsedAt, &t.RevokedAt, &t.CreatedAt)
	if errors.Is(e, sql.ErrNoRows) {
		return t, false, nil
	}
	if e == nil {
		e = json.Unmarshal([]byte(list), &t.Allow)
		if e == nil && t.Allow == nil {
			e = errors.New("invalid stored token address policy")
		}
	}
	return t, e == nil, e
}
func (t *AuthTx) CreateToken(item APIToken, hash string) (APIToken, error) {
	var used bool
	e := t.db.QueryRowContext(t.ctx, "SELECT EXISTS(SELECT 1 FROM api_token WHERE user_id=? AND name=?)", item.UserID, item.Name).Scan(&used)
	if e != nil {
		return item, e
	}
	if used {
		return item, ErrTokenName
	}
	ips, _ := json.Marshal(item.Allow)
	e = t.db.QueryRowContext(t.ctx, "INSERT INTO api_token(user_id,name,prefix,token_hash,role,ip_allowlist,expires_at,last_used_at,revoked_at,created_at) VALUES(?,?,?,?,?,?,?,'','',?) RETURNING id", item.UserID, item.Name, item.Prefix, hash, item.Role, string(ips), item.ExpiresAt, item.CreatedAt).Scan(&item.ID)
	return item, e
}
func (t *AuthTx) TokenByHash(h string) (APIToken, bool, error) {
	return tokenRow(t.db.QueryRowContext(t.ctx, "SELECT "+tokenCols+" FROM api_token WHERE token_hash=?", h))
}
func (t *AuthTx) RevokeToken(id, user int64, admin bool, now string) (bool, error) {
	return t.changed("UPDATE api_token SET revoked_at=CASE WHEN revoked_at='' THEN ? ELSE revoked_at END WHERE id=? AND (user_id=? OR ?)", now, id, user, admin)
}
func (t *AuthTx) TouchToken(id int64, now string) error {
	return t.exec("UPDATE api_token SET last_used_at=? WHERE id=?", now, id)
}
func (t *AuthTx) ListTokens(owner int64, admin bool, p Page) ([]APIToken, int, error) {
	var n int
	e := t.db.QueryRowContext(t.ctx, "SELECT COUNT(*) FROM api_token WHERE user_id=? OR ?", owner, admin).Scan(&n)
	if e != nil {
		return nil, 0, e
	}
	rows, e := t.db.QueryContext(t.ctx, "SELECT "+tokenCols+" FROM api_token WHERE user_id=? OR ? ORDER BY id DESC LIMIT ? OFFSET ?", owner, admin, p.Limit, p.Offset)
	if e != nil {
		return nil, 0, e
	}
	defer func() { _ = rows.Close() }()
	out := []APIToken{}
	for rows.Next() {
		v, _, e := tokenRow(rows)
		if e != nil {
			return nil, 0, e
		}
		out = append(out, v)
	}
	return out, n, rows.Err()
}
