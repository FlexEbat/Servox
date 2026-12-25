package store

import (
	"context"
	"database/sql"
	"errors"
	"servox/internal/validate"
	"strings"
	"time"
)

type AuthTx struct {
	*Tx
	ctx         context.Context
	mainVersion int // Validated by storage open; never infer v1 from a failed SQL query.
}

// AuthTransaction reserves SQLite's writer before decisions, so independent CLI
// and HTTP processes see the same authorization, last-admin and recovery state.
func (s *Store) AuthTransaction(ctx context.Context, fn func(*AuthTx) error) error {
	return s.Tx(ctx, func(t *Tx) error {
		if _, e := t.db.ExecContext(ctx, "UPDATE meta SET value=value WHERE key='master_key_check'"); e != nil {
			return e
		}
		return fn(&AuthTx{Tx: t, ctx: ctx, mainVersion: s.mainVersion})
	})
}

type UserView struct {
	ID                 int64  `json:"id,string"`
	Username           string `json:"username"`
	DisplayName        string `json:"display_name"`
	Email              string `json:"email"`
	Role               Role   `json:"role"`
	AuthSource         string `json:"auth_source"`
	MustChangePassword bool   `json:"must_change_password"`
	TOTPEnabled        bool   `json:"totp_enabled"`
	Locale             string `json:"locale"`
	Theme              string `json:"theme"`
	Timezone           string `json:"timezone"`
	Disabled           bool   `json:"disabled"`
}
type User struct {
	UserView
	PasswordHash    string    `json:"-"`
	SecretEnc       string    `json:"-"`
	LastStep        int64     `json:"-"`
	Failures, Level int       `json:"-"`
	LockedUntil     time.Time `json:"-"`
}

const userFields = "id,username,display_name,email,role,auth_source,must_change_password,totp_enabled,locale,theme,timezone,disabled,password_hash,totp_secret_enc,totp_last_step,failed_logins,lock_level,locked_until"
const findOIDCUser = "SELECT " + userFields + " FROM user WHERE auth_source='oidc' AND oidc_issuer=? AND oidc_subject=?"

type scanner interface{ Scan(...any) error }

func scanUser(row scanner) (User, bool, error) {
	var u User
	var lock string
	e := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Role, &u.AuthSource, &u.MustChangePassword, &u.TOTPEnabled, &u.Locale, &u.Theme, &u.Timezone, &u.Disabled, &u.PasswordHash, &u.SecretEnc, &u.LastStep, &u.Failures, &u.Level, &lock)
	if errors.Is(e, sql.ErrNoRows) {
		return User{}, false, nil
	}
	if e == nil && lock != "" {
		u.LockedUntil, e = time.Parse(time.RFC3339Nano, lock)
	}
	return u, e == nil, e
}
func (t *AuthTx) GetUser(id int64) (User, bool, error) {
	return scanUser(t.db.QueryRowContext(t.ctx, "SELECT "+userFields+" FROM user WHERE id=?", id))
}
func (t *AuthTx) GetUserByUsername(name string) (User, bool, error) {
	return scanUser(t.db.QueryRowContext(t.ctx, "SELECT "+userFields+" FROM user WHERE username=?", name))
}
func (t *AuthTx) CountUsers() (int, error) {
	var n int
	e := t.db.QueryRowContext(t.ctx, "SELECT count(*) FROM user").Scan(&n)
	return n, e
}
func (t *AuthTx) CountActiveAdmins() (int, error) {
	var n int
	e := t.db.QueryRowContext(t.ctx, "SELECT count(*) FROM user WHERE role='admin' AND disabled=0").Scan(&n)
	return n, e
}
func (t *AuthTx) Meta(k string) (string, error) { v, _, e := t.GetMeta(t.ctx, k); return v, e }
func (t *AuthTx) SetMeta(k, v string) error     { return t.PutMeta(t.ctx, k, v) }
func (t *AuthTx) Setting(k string) (string, error) {
	v, ok, e := readSetting(t.ctx, t.db, k)
	if !ok {
		return defaultSettings[k], e
	}
	return string(v), e
}
func (t *AuthTx) exec(q string, args ...any) error {
	_, e := t.db.ExecContext(t.ctx, q, args...)
	return e
}
func (t *AuthTx) changed(q string, args ...any) (bool, error) {
	res, e := t.db.ExecContext(t.ctx, q, args...)
	if e != nil {
		return false, e
	}
	n, e := res.RowsAffected()
	return n > 0, e
}

const stampLayout = "2006-01-02T15:04:05.000000000Z"

func stamp(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return at.UTC().Format(stampLayout)
}

var ErrUsernameTaken = errors.New("username_taken")
var ErrLastAdmin = errors.New("last_admin")

type NewUser struct {
	Profile   validate.UserInput
	Role      Role
	Hash      string
	Temporary bool
}

func (t *AuthTx) CreateUser(in NewUser, now time.Time) (User, error) {
	u := in.Profile
	_, found, e := t.GetUserByUsername(u.Username)
	if e != nil {
		return User{}, e
	}
	if found {
		return User{}, ErrUsernameTaken
	}
	at := stamp(now)
	out, _, e := scanUser(t.db.QueryRowContext(t.ctx, "INSERT INTO user(username,display_name,email,role,auth_source,password_hash,must_change_password,totp_secret_enc,totp_enabled,totp_last_step,oidc_issuer,oidc_subject,locale,theme,timezone,disabled,failed_logins,lock_level,locked_until,password_changed_at,last_login_at,created_at,updated_at) VALUES(?,?,?,?,'local',?,?,'',0,-1,'','',?,?,?,0,0,0,'',?,'',?,?) RETURNING "+userFields, u.Username, u.DisplayName, u.Email, in.Role, in.Hash, in.Temporary, u.Locale, u.Theme, u.Timezone, at, at, at))
	return out, e
}
func (t *AuthTx) ListUsers(page Page) ([]UserView, int, error) {
	return t.filteredUsers(UserFilter{}, page)
}
func (t *AuthTx) protectAdmin(old User, remove bool) error {
	if !remove || old.Role != RoleAdmin || old.Disabled {
		return nil
	}
	n, e := t.CountActiveAdmins()
	if e != nil {
		return e
	}
	if n <= 1 {
		return ErrLastAdmin
	}
	if old.AuthSource == "oidc" {
		local, e := t.Setting("auth.local_login_enabled")
		if e != nil {
			return e
		}
		if local == "false" {
			another, e := t.HasVerifiedOIDCAdminExcept(old.ID)
			if e != nil {
				return e
			}
			if !another {
				return ErrLastAdmin
			}
		}
	}
	return nil
}
func (t *AuthTx) UpdateUser(u User, p validate.UserInput, role Role, disabled bool, now time.Time) (User, bool, error) {
	if e := t.protectAdmin(u, disabled || role != RoleAdmin); e != nil {
		return User{}, false, e
	}
	if role != u.Role || disabled != u.Disabled {
		if e := t.InvalidatePre(u.ID); e != nil {
			return User{}, false, e
		}
		if e := t.DeleteSessionsByUser(u.ID, ""); e != nil {
			return User{}, false, e
		}
	}
	return scanUser(t.db.QueryRowContext(t.ctx, "UPDATE user SET display_name=?,email=?,locale=?,theme=?,timezone=?,role=?,disabled=?,updated_at=? WHERE id=? RETURNING "+userFields, p.DisplayName, p.Email, p.Locale, p.Theme, p.Timezone, role, disabled, stamp(now), u.ID))
}
func (t *AuthTx) DeleteUser(u User) (bool, error) {
	if e := t.protectAdmin(u, true); e != nil {
		return false, e
	}
	if e := t.InvalidatePre(u.ID); e != nil {
		return false, e
	}
	return t.changed("DELETE FROM user WHERE id=?", u.ID)
}
func (t *AuthTx) RegisterLoginFailure(id int64, n, level int, until time.Time) error {
	return t.exec("UPDATE user SET failed_logins=?,lock_level=?,locked_until=? WHERE id=?", n, level, stamp(until), id)
}
func (t *AuthTx) ResetLoginFailures(id int64) error {
	return t.RegisterLoginFailure(id, 0, 0, time.Time{})
}
func (t *AuthTx) RehashPassword(id int64, hash string) error {
	return t.exec("UPDATE user SET password_hash=? WHERE id=? AND password_hash<>?", hash, id, hash)
}
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	e := s.main.QueryRowContext(ctx, "SELECT count(*) FROM user").Scan(&n)
	return n, e
}
func (t *AuthTx) SuccessfulLogin(id int64, hash string, now time.Time) error {
	return t.exec("UPDATE user SET failed_logins=0,lock_level=0,locked_until='',last_login_at=?,password_hash=? WHERE id=?", stamp(now), hash, id)
}
func (t *AuthTx) SetPassword(id int64, hash string, temporary bool, except string, now time.Time) error {
	if e := t.DeleteSessionsByUser(id, except); e != nil {
		return e
	}
	if e := t.exec("UPDATE session SET step_up_until='' WHERE user_id=?", id); e != nil {
		return e
	}
	return t.exec("UPDATE user SET password_hash=?,must_change_password=?,password_changed_at=?,updated_at=?,failed_logins=0,lock_level=0,locked_until='' WHERE id=?", hash, temporary, stamp(now), stamp(now), id)
}
func (t *AuthTx) SetSeed(id int64, enc string, enabled bool, step int64) error {
	return t.exec("UPDATE user SET totp_secret_enc=?,totp_enabled=?,totp_last_step=? WHERE id=?", enc, enabled, step, id)
}
func (t *AuthTx) SetTOTPStep(id, step int64) (bool, error) {
	return t.changed("UPDATE user SET totp_last_step=? WHERE id=? AND totp_last_step<?", step, id, step)
}
func (t *AuthTx) ReplaceRecoveryCodes(id int64, hashes []string) error {
	if e := t.exec("DELETE FROM recovery_code WHERE user_id=?", id); e != nil {
		return e
	}
	for _, h := range hashes {
		if e := t.exec("INSERT INTO recovery_code(user_id,code_hmac,used_at) VALUES(?,?,'')", id, h); e != nil {
			return e
		}
	}
	return nil
}
func (t *AuthTx) ConsumeRecoveryCode(id int64, h string, now time.Time) (bool, error) {
	return t.changed("UPDATE recovery_code SET used_at=? WHERE user_id=? AND code_hmac=? AND used_at=''", stamp(now), id, h)
}
func (t *AuthTx) BumpLoginAttempt(ip string, now time.Time) (int, error) {
	var n int
	e := t.db.QueryRowContext(t.ctx, "INSERT INTO login_attempt(ip,window_start,count) VALUES(?,?,1) ON CONFLICT(ip,window_start) DO UPDATE SET count=min(11,count+1) RETURNING count", ip, stamp(now.Truncate(time.Minute))).Scan(&n)
	return n, e
}
func (t *AuthTx) PurgeLoginAttempts(before time.Time) error {
	return t.exec("DELETE FROM login_attempt WHERE window_start<?", stamp(before))
}

func (s *Store) GetUser(ctx context.Context, id int64) (User, bool, error) {
	return scanUser(s.main.QueryRowContext(ctx, "SELECT "+userFields+" FROM user WHERE id=?", id))
}
func (s *Store) GetUserByUsername(ctx context.Context, name string) (User, bool, error) {
	return scanUser(s.main.QueryRowContext(ctx, "SELECT "+userFields+" FROM user WHERE username=?", name))
}

func (t *AuthTx) filteredUsers(f UserFilter, p Page) ([]UserView, int, error) {
	if p.Limit < 1 || p.Limit > 200 || p.Offset < 0 {
		return nil, 0, errors.New("invalid page")
	}
	pattern := "%"
	if f.Username != nil {
		pattern = "%" + strings.NewReplacer("\\", "\\\\", "%", "\\%", "_", "\\_").Replace(*f.Username) + "%"
	}
	const where = ` WHERE username LIKE ? ESCAPE '\' AND (? IS NULL OR role=?) AND (? IS NULL OR disabled=?)`
	var total int
	if e := t.db.QueryRowContext(t.ctx, "SELECT count(*) FROM user"+where, pattern, f.Role, f.Role, f.Disabled, f.Disabled).Scan(&total); e != nil {
		return nil, 0, e
	}
	rows, e := t.db.QueryContext(t.ctx, "SELECT "+userFields+" FROM user"+where+" ORDER BY username,id LIMIT ? OFFSET ?", pattern, f.Role, f.Role, f.Disabled, f.Disabled, p.Limit, p.Offset)
	if e != nil {
		return nil, 0, e
	}
	defer func() { _ = rows.Close() }()
	list := []UserView{}
	for rows.Next() {
		u, _, e := scanUser(rows)
		if e != nil {
			return nil, 0, e
		}
		list = append(list, u.UserView)
	}
	return list, total, rows.Err()
}
