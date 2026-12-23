package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"servox/internal/audit"
	"servox/internal/store"
	"servox/internal/validate"
	"strings"
	"time"
)

type IssuedToken struct {
	Item  store.APIToken `json:"item"`
	Token string         `json:"token"`
}

func (IssuedToken) LogValue() slog.Value { return slog.StringValue("[redacted]") }
func (IssuedToken) String() string       { return "[redacted]" }
func (IssuedToken) GoString() string     { return "[redacted]" }
func stampTime(t time.Time) string       { return t.UTC().Format(audit.Stamp) }
func rank(role store.Role) int {
	switch role {
	case store.RoleViewer:
		return 0
	case store.RoleOperator:
		return 1
	case store.RoleAdmin:
		return 2
	}
	return -1
}
func field[T any](m map[string]json.RawMessage, k string, def T) (T, bool) {
	b, ok := m[k]
	if !ok {
		return def, true
	}
	var v *T
	if json.Unmarshal(b, &v) != nil || v == nil {
		return def, false
	}
	return *v, true
}
func canonicalCIDRs(raw []string) ([]string, bool) {
	out := make([]string, 0, len(raw))
	if len(raw) > 64 {
		return nil, false
	}
	seen := map[netip.Prefix]bool{}
	for _, s := range raw {
		p, e := netip.ParsePrefix(s)
		if e != nil || p.Addr().Zone() != "" {
			return nil, false
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return nil, false
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		p = p.Masked()
		if !seen[p] {
			seen[p] = true
			out = append(out, p.String())
		}
	}
	return out, true
}
func permittedIP(list []string, remote string) bool {
	if len(list) == 0 {
		return true
	}
	ip, e := netip.ParseAddr(remote)
	if e != nil {
		return false
	}
	for _, cidr := range list {
		p, e := netip.ParsePrefix(cidr)
		if e == nil && p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}
func bearerShape(raw string) bool {
	if len(raw) != 47 || !strings.HasPrefix(raw, "svx_") {
		return false
	}
	b, e := base64.RawURLEncoding.Strict().DecodeString(raw[4:])
	return e == nil && len(b) == 32
}
func (s *Service) tokens(t *store.AuthTx, a access, op string, in Input) (Result, error) {
	var out Result
	switch op {
	case "tokens.list":
		v, n, e := t.ListTokens(a.u.ID, a.u.Role == store.RoleAdmin, in.Page)
		out.Data = map[string]any{"items": v, "total": n}
		return out, e
	case "tokens.delete":
		id, ok := validate.ParseID(in.ID)
		if !ok {
			return out, deny(404, "not_found")
		}
		ok, e := t.RevokeToken(id, a.u.ID, a.u.Role == store.RoleAdmin, stampTime(a.now))
		if e == nil && !ok {
			e = deny(404, "not_found")
		}
		return out, e
	case "tokens.create":
		m := in.Identity
		name, ok := field(m, "name", "")
		name, c := validate.Text(name, validate.TextRule{Field: "name", Required: true, Name: true, Max: 64})
		if !ok || c != "" || strings.ContainsAny(name, "\r\n\t") {
			return out, validation("token_invalid", "name")
		}
		r, ok := field(m, "role", "viewer")
		role, e := roleValue(r)
		if !ok || e != nil {
			return out, validation("role_invalid", "role")
		}
		if rank(role) > rank(a.u.Role) {
			return out, deny(403, "forbidden")
		}
		if role != store.RoleViewer {
			if e = a.requireStep(); e != nil {
				return out, e
			}
		}
		expires, ok := field(m, "expires_at", stampTime(a.now.Add(90*24*time.Hour)))
		expiry, e := time.Parse(time.RFC3339Nano, expires)
		if !ok || e != nil || !expiry.After(a.now) || expiry.After(a.now.Add(365*24*time.Hour)) {
			return out, validation("token_invalid", "expires_at")
		}
		allow, ok := field(m, "ip_allowlist", []string{})
		ips, valid := canonicalCIDRs(allow)
		if !ok || !valid {
			return out, validation("cidr_invalid", "ip_allowlist")
		}
		raw := "svx_" + token()
		item, e := t.CreateToken(store.APIToken{UserID: a.u.ID, Name: name, Prefix: raw[:8], Role: role, Allow: ips, ExpiresAt: stampTime(expiry), CreatedAt: stampTime(a.now)}, digest(raw))
		if errors.Is(e, store.ErrTokenName) {
			return out, deny(409, "token_name_taken")
		}
		if e == nil {
			out.Data = IssuedToken{item, raw}
		}
		return out, e
	default:
		return out, deny(404, "not_found")
	}
}

// A bearer carries no browser session, refresh credential, or step-up window.
// Only explicitly permitted object-reading operations can proceed.
func (s *Service) Bearer(ctx context.Context, raw, ip, op string, input func() (Input, error)) (Result, error) {
	var out Result
	if !bearerShape(raw) {
		return out, deny(401, "unauthenticated")
	}
	with := func(fn func(*store.AuthTx, access) error) error {
		return s.db.AuthTransaction(ctx, func(t *store.AuthTx) error {
			now := s.now().UTC()
			v, ok, e := t.TokenByHash(digest(raw))
			if e != nil {
				return e
			}
			if !ok || v.RevokedAt != "" || !permittedIP(v.Allow, ip) {
				return deny(401, "unauthenticated")
			}
			expiry, e := time.Parse(time.RFC3339Nano, v.ExpiresAt)
			if e != nil || !now.Before(expiry) {
				return deny(401, "unauthenticated")
			}
			u, found, e := t.GetUser(v.UserID)
			if e != nil {
				return e
			}
			if !found || u.Disabled {
				return deny(401, "unauthenticated")
			}
			p, e := policies(t)
			if e != nil {
				return e
			}
			if e = applyOIDCPolicy(t, u, &p); e != nil {
				return e
			}
			a := access{u: u, p: p, now: now}
			if a.restricted() {
				return deny(401, "unauthenticated")
			}
			if rank(v.Role) < rank(u.Role) {
				a.u.Role = v.Role
			}
			markActor(ctx, "token", v.ID, u.Username)
			switch op {
			case "me":
			case "audit.list", "audit.verify":
				if a.u.Role != store.RoleAdmin {
					return deny(403, "forbidden")
				}
			default:
				return deny(403, "forbidden")
			}
			if fn == nil {
				return nil
			}
			if v.LastUsedAt != "" {
				last, e := time.Parse(time.RFC3339Nano, v.LastUsedAt)
				if e != nil {
					return e
				}
				if now.Before(last.Add(time.Minute)) {
					return fn(t, a)
				}
			}
			if e = t.TouchToken(v.ID, stampTime(now)); e != nil {
				return e
			}
			return fn(t, a)
		})
	}
	if e := with(nil); e != nil {
		return out, e
	}
	in, e := input()
	if e != nil {
		return out, e
	}
	e = with(func(t *store.AuthTx, a access) error { var err error; out, err = s.perform(t, a, op, in); return err })
	return out, e
}
