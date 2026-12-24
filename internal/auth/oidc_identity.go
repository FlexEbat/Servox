package auth

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/coreos/go-oidc/v3/oidc"
	"net/mail"
	"servox/internal/store"
	"servox/internal/validate"
	"slices"
	"strings"
	"time"
)

type claims struct {
	name, email string
	role        store.Role
}

func mapped(id *oidc.IDToken, c OIDCConfig) (claims, bool) {
	var m map[string]json.RawMessage
	if id.Claims(&m) != nil {
		return claims{}, false
	}
	name, ok := field(m, c.NameClaim, "")
	if !ok {
		return claims{}, false
	}
	groups, ok := field(m, c.GroupClaim, []string{})
	if !ok || len(groups) > 256 {
		return claims{}, false
	}
	role := store.Role("")
	for _, g := range groups {
		r, found := c.GroupRoles[g]
		if found && rank(r) > rank(role) {
			role = r
		}
	}
	if role == "" {
		return claims{}, false
	}
	email, ok := field(m, "email", "")
	verified, verifiedOK := field(m, "email_verified", false)
	if !ok || !verifiedOK || !verified {
		email = ""
	}
	address, e := mail.ParseAddress(email)
	if email != "" && (e != nil || address.Address != email) {
		email = ""
	}
	if len(c.AllowedDomains) > 0 {
		at := strings.LastIndexByte(email, '@')
		if at < 0 || !slices.Contains(c.AllowedDomains, strings.ToLower(email[at+1:])) {
			return claims{}, false
		}
	}
	return claims{name, email, role}, true
}
func (s *Service) finishIdentity(ctx context.Context, c Client, st oidcState, v flow, id *oidc.IDToken) (Result, string, error) {
	var out Result
	var denied error
	now := s.now().UTC()
	identity, matched := mapped(id, st.Config)
	e := s.db.AuthTransaction(ctx, func(t *store.AuthTx) error {
		current, e := readOIDC(t)
		if e != nil {
			return e
		}
		if !current.Config.Enabled || current.Generation != v.Generation {
			return deny(409, "conflict_state")
		}
		claimed, e := t.ConsumeFlow("claimed."+digest(v.State), now.Unix())
		if e != nil {
			return e
		}
		if !claimed {
			return deny(401, "invalid_credentials")
		}
		u, found, e := t.UserByOIDC(id.Issuer, id.Subject)
		if e != nil {
			return e
		}
		if !matched {
			denied = deny(403, "forbidden")
			if !found {
				return nil
			}
			markActor(ctx, "user", u.ID, u.Username)
			if e = t.RevokeIdentity(u.ID, now); e != nil {
				return e
			}
			return current.removeVerifiedAdmin(t, u.ID)
		}
		if found && u.Disabled || !found && !st.Config.AutoCreate {
			return deny(403, "forbidden")
		}
		if v.Session != "" && (!found || v.UserID != u.ID) {
			return deny(403, "forbidden")
		}
		profile := firstProfile("")
		if found {
			profile = validate.UserInput{Username: u.Username, DisplayName: identity.name, Email: identity.email, Locale: u.Locale, Theme: u.Theme, Timezone: u.Timezone}
		} else {
			name, invalid := validate.Username(identity.name)
			_, exists, e := t.GetUserByUsername(name)
			if e != nil {
				return e
			}
			if invalid != "" || exists {
				name = "oidc-" + digest(id.Issuer + "\x00" + id.Subject)[:24]
			}
			profile = firstProfile(name)
			profile.DisplayName = identity.name
			profile.Email = identity.email
		}
		profile, invalid := validate.User(profile)
		if invalid != "" {
			return deny(403, "forbidden")
		}
		oldRole := u.Role
		if found {
			oldID := u.ID
			u, _, e = t.UpdateUser(u, profile, identity.role, u.Disabled, now)
			if errors.Is(e, store.ErrLastAdmin) {
				denied = deny(403, "forbidden")
				if e = t.RevokeIdentity(oldID, now); e != nil {
					return e
				}
				return current.removeVerifiedAdmin(t, oldID)
			}
		} else {
			u, e = t.CreateOIDC(profile, identity.role, id.Issuer, id.Subject, now)
		}
		if e != nil {
			return e
		}
		if found && oldRole != u.Role {
			if e = s.recordRoleChange(t, ctx, u, oldRole); e != nil {
				return e
			}
		}
		p, e := policies(t)
		if e != nil {
			return e
		}
		p.trustIDP = st.Config.TrustIDPMFA
		markActor(ctx, "user", u.ID, u.Username)
		var ss store.Session
		if v.Session != "" {
			var ok bool
			ss, ok, e = liveStepSession(t, v.Session, u.ID, p, now)
			if e != nil {
				return e
			}
			if !ok {
				denied = deny(401, "unauthenticated")
				return nil
			}
		}
		if !st.Config.TrustIDPMFA && u.TOTPEnabled {
			if e = t.PurgePre(now); e != nil {
				return e
			}
			raw := token()
			if e = t.PutPre(digest(raw), store.PreSession{UserID: u.ID, Binding: binding(u), Expires: now.Add(5 * time.Minute).Unix(), OIDCGeneration: v.Generation, StepSession: ss.ID}); e != nil {
				return e
			}
			out = Result{Pre: raw, PreserveSession: ss.ID != "", Data: map[string]bool{"needs_totp": true}}
			return s.event(t, ctx, "auth.password_verified", "ok", 0)
		}
		if ss.ID != "" {
			if !st.Config.TrustIDPMFA {
				return deny(403, "step_up_required")
			}
			if e = t.SetStepUp(ss.ID, now.Add(5*time.Minute)); e != nil {
				return e
			}
			return s.event(t, ctx, "auth.step_up", "ok", 0)
		}
		if e = t.SuccessfulLogin(u.ID, "", now); e != nil {
			return e
		}
		out, e = issue(t, u, p, c, now)
		if e != nil {
			return e
		}
		if !needsEnrollment(u, p) {
			if e = recordVerified(t, current, u); e != nil {
				return e
			}
		}
		return s.event(t, ctx, "auth.oidc", "ok", 0)
	})
	if e == nil {
		e = denied
	}
	if e != nil {
		return Result{}, "", e
	}
	return out, v.Next, nil
}

// The caller commits retirement before returning 401. Never retire someone
// else's session or translate a storage failure into an authentication denial.
func liveStepSession(t *store.AuthTx, id string, owner int64, p Policies, now time.Time) (store.Session, bool, error) {
	ss, found, e := t.GetSession(id)
	if e != nil || !found || ss.UserID != owner {
		return store.Session{}, false, e
	}
	if ss.Expired(now, time.Duration(p.Idle)*time.Minute, time.Duration(p.Absolute)*time.Hour) {
		_, e = t.DeleteSession(id, owner)
		return store.Session{}, false, e
	}
	return ss, true, nil
}

func recordVerified(t *store.AuthTx, st oidcState, u store.User) error {
	st.Verified = true
	if u.Role == store.RoleAdmin {
		if !slices.Contains(st.VerifiedAdmins, u.ID) {
			st.VerifiedAdmins = append(st.VerifiedAdmins, u.ID)
		}
	} else if i := slices.Index(st.VerifiedAdmins, u.ID); i >= 0 {
		st.VerifiedAdmins = slices.Delete(st.VerifiedAdmins, i, i+1)
	}
	return st.save(t)
}
func (st oidcState) removeVerifiedAdmin(t *store.AuthTx, id int64) error {
	if i := slices.Index(st.VerifiedAdmins, id); i >= 0 {
		st.VerifiedAdmins = slices.Delete(st.VerifiedAdmins, i, i+1)
		return st.save(t)
	}
	return nil
}
func needsEnrollment(u store.User, p Policies) bool {
	return p.Require2FA && !u.TOTPEnabled && (u.AuthSource != "oidc" || !p.trustIDP)
}
func applyOIDCPolicy(t *store.AuthTx, u store.User, p *Policies) error {
	if u.AuthSource != "oidc" {
		return nil
	}
	st, e := readOIDC(t)
	if e != nil {
		return e
	}
	issuer, _, e := t.OIDCIdentity(u.ID)
	if e != nil {
		return e
	}
	if !st.Config.Enabled || st.Config.Issuer != issuer {
		return deny(401, "unauthenticated")
	}
	p.trustIDP = st.Config.TrustIDPMFA
	return nil
}
