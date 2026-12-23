package auth

import (
	"context"
	"errors"
	"servox/internal/store"
	"servox/internal/validate"
	"time"
)

func failure(u store.User, now time.Time) (int, int, time.Time) {
	n := u.Failures + 1
	if n < 5 {
		return n, u.Level, time.Time{}
	}
	level := min(8, max(1, u.Level+1))
	delay := min(24*time.Hour, 15*time.Minute*(1<<(level-1)))
	return 0, level, now.Add(delay)
}
func binding(u store.User) string {
	return digest(u.PasswordHash + "|" + u.SecretEnc + "|" + string(u.Role))
}
func (s *Service) Login(ctx context.Context, c Client, name, pw string) (Result, error) {
	now := s.now().UTC()
	var previous store.User
	var found, limited bool
	var p Policies
	normalized, _ := validate.Username(name)
	e := s.db.AuthTransaction(ctx, func(t *store.AuthTx) error {
		if e := t.PurgeLoginAttempts(now.Truncate(time.Minute)); e != nil {
			return e
		}
		n, e := t.BumpLoginAttempt(clip(c.IP, 64), now)
		if e != nil {
			return e
		}
		limited = n > 10
		if limited {
			return nil
		}
		p, e = policies(t)
		if e != nil {
			return e
		}
		previous, found, e = t.GetUserByUsername(normalized)
		return e
	})
	if e != nil {
		return Result{}, e
	}
	if limited {
		return Result{}, &Fault{Status: 429, Code: "rate_limited", RetryAfter: 60 - now.Second()}
	}
	candidate := s.dummy
	if found && previous.AuthSource == "local" && previous.PasswordHash != "" {
		candidate = previous.PasswordHash
	}
	valid, rehash := verifyPassword(pw, candidate)
	next := candidate
	if valid && rehash && found && p.Local && !previous.Disabled && !now.Before(previous.LockedUntil) {
		next = hashPassword(pw, policy)
	}
	var out Result
	var rejected bool
	e = s.db.AuthTransaction(ctx, func(t *store.AuthTx) error {
		u, ok, e := t.GetUserByUsername(normalized)
		if e != nil {
			return e
		}
		p, e = policies(t)
		if e != nil {
			return e
		}
		if !p.Local || !ok || !found || u.ID != previous.ID || u.PasswordHash != previous.PasswordHash || u.AuthSource != "local" || u.Disabled || now.Before(u.LockedUntil) {
			rejected = true
			return nil
		}
		if !valid {
			rejected = true
			n, l, until := failure(u, now)
			if e = t.RegisterLoginFailure(u.ID, n, l, until); e != nil {
				return e
			}
			if !until.IsZero() {
				markActor(ctx, "user", u.ID, u.Username)
				return s.event(t, ctx, "auth.lockout", "denied", 401)
			}
			return nil
		}
		if u.TOTPEnabled {
			// Password verification may upgrade an older PHC, but the
			// lockout history and last_login_at describe a completed login.
			if e = t.RehashPassword(u.ID, next); e != nil {
				return e
			}
			u.PasswordHash = next
			if e = t.PurgePre(now); e != nil {
				return e
			}
			raw := token()
			if e = t.PutPre(digest(raw), store.PreSession{UserID: u.ID, Binding: binding(u), Expires: now.Add(5 * time.Minute).Unix()}); e != nil {
				return e
			}
			out = Result{Pre: raw, Data: map[string]bool{"needs_totp": true}}
			markActor(ctx, "user", u.ID, u.Username)
			return s.event(t, ctx, "auth.password_verified", "ok", 0)
		}
		if e = t.SuccessfulLogin(u.ID, next, now); e != nil {
			return e
		}
		out, e = issue(t, u, p, c, now)
		if e != nil {
			return e
		}
		markActor(ctx, "user", u.ID, u.Username)
		return s.event(t, ctx, "auth.login", "ok", 0)
	})
	if e == nil && rejected {
		e = deny(401, "invalid_credentials")
	}
	return out, e
}
func (s *Service) Second(ctx context.Context, c Client, raw, code string) (Result, error) {
	var out Result
	var rejected error
	now := s.now().UTC()
	h := digest(raw)
	e := s.db.AuthTransaction(ctx, func(t *store.AuthTx) error {
		pre, ok, e := t.GetPre(h)
		if e != nil {
			return e
		}
		if !ok {
			return deny(401, "unauthenticated")
		}
		u, found, e := t.GetUser(pre.UserID)
		if e != nil {
			return e
		}
		p, e := policies(t)
		if e != nil {
			return e
		}
		var oidcCfg oidcState
		validSource := p.Local && u.AuthSource == "local" && pre.OIDCGeneration == ""
		if u.AuthSource == "oidc" && pre.OIDCGeneration != "" {
			oidcCfg, e = readOIDC(t)
			if e != nil {
				return e
			}
			validSource = oidcCfg.Config.Enabled && oidcCfg.Generation == pre.OIDCGeneration && !oidcCfg.Config.TrustIDPMFA
		}
		if !found || u.Disabled || !validSource || !u.TOTPEnabled || now.Before(u.LockedUntil) || binding(u) != pre.Binding || now.Unix() >= pre.Expires || pre.Attempts >= 5 {
			rejected = deny(401, "unauthenticated")
			return t.DeletePre(h)
		}
		if e = s.factor(t, u, code, now); e != nil {
			var f *Fault
			if !errors.As(e, &f) {
				return e
			}
			rejected = e
			pre.Attempts++
			if pre.Attempts >= 5 {
				return t.DeletePre(h)
			}
			return t.PutPre(h, pre)
		}
		if e = t.DeletePre(h); e != nil {
			return e
		}
		if pre.OIDCGeneration != "" {
			if pre.StepSession != "" {
				ss, ok, e := t.GetSession(pre.StepSession)
				if e != nil {
					return e
				}
				if !ok || ss.UserID != u.ID || ss.Expired(now, time.Duration(p.Idle)*time.Minute, time.Duration(p.Absolute)*time.Hour) {
					rejected = deny(401, "unauthenticated")
					return nil
				}
				if e = t.SetStepUp(ss.ID, now.Add(5*time.Minute)); e != nil {
					return e
				}
				out.ClearPre = true
				markActor(ctx, "user", u.ID, u.Username)
				return s.event(t, ctx, "auth.step_up", "ok", 0)
			}
			if e = recordVerified(t, oidcCfg, u); e != nil {
				return e
			}
		}
		if e = t.SuccessfulLogin(u.ID, u.PasswordHash, now); e != nil {
			return e
		}
		out, e = issue(t, u, p, c, now)
		if e != nil {
			return e
		}
		markActor(ctx, "user", u.ID, u.Username)
		return s.event(t, ctx, "auth.login", "ok", 0)
	})
	if e == nil {
		e = rejected
	}
	return out, e
}
