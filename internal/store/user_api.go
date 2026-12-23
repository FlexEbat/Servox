package store

import (
	"context"
	"errors"
	"servox/internal/validate"
	"time"
)

type UserFilter struct {
	Username *string
	Role     *Role
	Disabled *bool
}
type UserPatch struct {
	DisplayName, Email, Locale, Theme, Timezone *string
	Role                                        *Role
	Disabled                                    *bool
}

func (s *Store) CreateUser(ctx context.Context, in NewUser) (User, error) {
	var u User
	e := s.AuthTransaction(ctx, func(t *AuthTx) error {
		p, code := validate.User(in.Profile)
		if code != "" {
			return errors.New(string(code))
		}
		in.Profile = p
		var e error
		u, e = t.CreateUser(in, time.Now())
		return e
	})
	return u, e
}
func (s *Store) CountActiveAdmins(ctx context.Context) (int, error) {
	var n int
	e := s.main.QueryRowContext(ctx, "SELECT count(*) FROM user WHERE role='admin' AND disabled=0").Scan(&n)
	return n, e
}
func (s *Store) ListUsers(ctx context.Context, f UserFilter, p Page) ([]UserView, int, error) {
	var list []UserView
	var n int
	e := s.AuthTransaction(ctx, func(t *AuthTx) error { var e error; list, n, e = t.filteredUsers(f, p); return e })
	return list, n, e
}
func (s *Store) UpdateUser(ctx context.Context, id int64, p UserPatch) (User, bool, error) {
	var out User
	var ok bool
	e := s.AuthTransaction(ctx, func(t *AuthTx) error {
		u, found, e := t.GetUser(id)
		if e != nil || !found {
			return e
		}
		v := validate.UserInput{Username: u.Username, DisplayName: u.DisplayName, Email: u.Email, Locale: u.Locale, Theme: u.Theme, Timezone: u.Timezone}
		for _, pair := range []struct{ dst, src *string }{{&v.DisplayName, p.DisplayName}, {&v.Email, p.Email}, {&v.Locale, p.Locale}, {&v.Theme, p.Theme}, {&v.Timezone, p.Timezone}} {
			if pair.src != nil {
				*pair.dst = *pair.src
			}
		}
		v, code := validate.User(v)
		if code != "" {
			return errors.New(string(code))
		}
		role, disabled := u.Role, u.Disabled
		if p.Role != nil {
			role = *p.Role
		}
		if p.Disabled != nil {
			disabled = *p.Disabled
		}
		out, ok, e = t.UpdateUser(u, v, role, disabled, time.Now())
		return e
	})
	return out, ok, e
}
func (s *Store) DeleteUser(ctx context.Context, id int64) (bool, error) {
	var out bool
	e := s.AuthTransaction(ctx, func(t *AuthTx) error {
		u, ok, e := t.GetUser(id)
		if e != nil || !ok {
			return e
		}
		out, e = t.DeleteUser(u)
		return e
	})
	return out, e
}
func (s *Store) BumpLoginAttempt(ctx context.Context, ip string, now time.Time) (int, error) {
	var n int
	e := s.AuthTransaction(ctx, func(t *AuthTx) error { var e error; n, e = t.BumpLoginAttempt(ip, now); return e })
	return n, e
}
func (s *Store) PurgeLoginAttempts(ctx context.Context, before time.Time) error {
	return s.AuthTransaction(ctx, func(t *AuthTx) error { return t.PurgeLoginAttempts(before) })
}
func (s *Store) RegisterLoginFailure(ctx context.Context, id int64, n, level int, until time.Time) error {
	return s.AuthTransaction(ctx, func(t *AuthTx) error { return t.RegisterLoginFailure(id, n, level, until) })
}
func (s *Store) ResetLoginFailures(ctx context.Context, id int64) error {
	return s.AuthTransaction(ctx, func(t *AuthTx) error { return t.ResetLoginFailures(id) })
}
func (s *Store) SetTOTPStep(ctx context.Context, id, step int64) (bool, error) {
	var ok bool
	e := s.AuthTransaction(ctx, func(t *AuthTx) error { var e error; ok, e = t.SetTOTPStep(id, step); return e })
	return ok, e
}
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, id int64, hashes []string) error {
	return s.AuthTransaction(ctx, func(t *AuthTx) error { return t.ReplaceRecoveryCodes(id, hashes) })
}
func (s *Store) ConsumeRecoveryCode(ctx context.Context, id int64, hash string, now time.Time) (bool, error) {
	var ok bool
	e := s.AuthTransaction(ctx, func(t *AuthTx) error { var e error; ok, e = t.ConsumeRecoveryCode(id, hash, now); return e })
	return ok, e
}
func (s *Store) CreateSession(ctx context.Context, ss Session) error {
	return s.AuthTransaction(ctx, func(t *AuthTx) error { return t.CreateSession(ss) })
}
func (s *Store) DeleteSession(ctx context.Context, id string) (bool, error) {
	var ok bool
	e := s.AuthTransaction(ctx, func(t *AuthTx) error { var e error; ok, e = t.changed("DELETE FROM session WHERE id=?", id); return e })
	return ok, e
}
func (s *Store) TouchSession(ctx context.Context, id string, now time.Time) error {
	return s.AuthTransaction(ctx, func(t *AuthTx) error { return t.TouchSession(id, now) })
}
func (s *Store) DeleteSessionsByUser(ctx context.Context, user int64, except string) error {
	return s.AuthTransaction(ctx, func(t *AuthTx) error { return t.DeleteSessionsByUser(user, except) })
}
func (s *Store) PurgeExpiredSessions(ctx context.Context, now time.Time) error {
	return s.AuthTransaction(ctx, func(t *AuthTx) error { return t.PurgeExpiredSessions(now) })
}
