package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"servox/internal/secrets"
	"servox/internal/store"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const SettingsFields = "retention.jobs_days retention.job_output_days retention.audit_days retention.alerts_days retention.metrics_raw_hours retention.metrics_rollup_days retention.metrics_other_days retention.terminal_rec_days session.idle_minutes session.absolute_hours auth.require_2fa auth.local_login_enabled"
const OIDCFields = "enabled issuer client_id scopes name_claim group_claim group_roles auto_create allowed_email_domains trust_idp_mfa client_secret"

var keyRanges = map[string][2]int{"retention.jobs_days": {1, 3650}, "retention.job_output_days": {1, 3650}, "retention.audit_days": {30, 3650}, "retention.alerts_days": {1, 3650}, "retention.metrics_raw_hours": {6, 720}, "retention.metrics_rollup_days": {1, 730}, "retention.metrics_other_days": {1, 365}, "retention.terminal_rec_days": {1, 365}, "session.idle_minutes": {5, 1440}, "session.absolute_hours": {1, 168}}

func settings(t *store.AuthTx) (map[string]json.RawMessage, error) {
	v := map[string]json.RawMessage{}
	for k := range strings.FieldsSeq(SettingsFields) {
		s, e := t.Setting(k)
		if e != nil {
			return nil, e
		}
		v[k] = json.RawMessage(s)
	}
	return v, nil
}

type OIDCConfig struct {
	Enabled        bool                  `json:"enabled"`
	Issuer         string                `json:"issuer"`
	ClientID       string                `json:"client_id"`
	Scopes         []string              `json:"scopes"`
	NameClaim      string                `json:"name_claim"`
	GroupClaim     string                `json:"group_claim"`
	GroupRoles     map[string]store.Role `json:"group_roles"`
	AutoCreate     bool                  `json:"auto_create"`
	AllowedDomains []string              `json:"allowed_email_domains"`
	TrustIDPMFA    bool                  `json:"trust_idp_mfa"`
}
type oidcState struct {
	Format         int        `json:"format"`
	Generation     string     `json:"generation"`
	Config         OIDCConfig `json:"config"`
	Secret         string     `json:"client_secret_enc"`
	Verified       bool       `json:"verified"`
	VerifiedAdmins []int64    `json:"verified_admins,omitempty"`
}
type OIDCView struct {
	OIDCConfig
	HasSecret bool `json:"has_client_secret"`
	Verified  bool `json:"verified"`
}

func defaultsOIDC() OIDCConfig {
	return OIDCConfig{Scopes: []string{"openid", "profile", "email"}, NameClaim: "preferred_username", GroupClaim: "groups", GroupRoles: map[string]store.Role{}, AllowedDomains: []string{}}
}
func (s oidcState) view() OIDCView { return OIDCView{s.Config, s.Secret != "", s.Verified} }
func (s oidcState) save(t *store.AuthTx) error {
	b, _ := json.Marshal(s) // #nosec G117 -- Private DTO contains only JSON-safe scalars, arrays, string maps and an already sealed credential. The public projection never includes ciphertext.
	return t.SetSettingJSON("oidc", b)
}

var errUnknownOIDC = errors.New("unsupported OIDC configuration")

func readOIDC(t *store.AuthTx) (oidcState, error) {
	var s oidcState
	v, e := t.Setting("oidc")
	if e != nil {
		return s, e
	}
	if v == "{}" {
		s.Config = defaultsOIDC()
		return s, nil
	}
	d := json.NewDecoder(strings.NewReader(v))
	d.DisallowUnknownFields()
	// Accept the original single-admin representation without crediting any
	// unverified account; the next write emits only the multi-admin form.
	var saved struct {
		*oidcState
		LegacyAdmin int64 `json:"verified_admin"`
	}
	saved.oidcState = &s
	if e = d.Decode(&saved); e != nil || s.Format != 1 || s.Generation == "" {
		return s, errUnknownOIDC
	}
	if len(s.VerifiedAdmins) == 0 && saved.LegacyAdmin > 0 {
		s.VerifiedAdmins = []int64{saved.LegacyAdmin}
	}
	return s, nil
}

var claimName = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9._:/-]{0,127}$")

func validIssuer(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && validProviderURL(raw, u) && u.RawQuery == "" && !u.ForceQuery
}

func validProviderURL(raw string, u *url.URL) bool {
	return len(raw) <= 2048 && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Opaque == "" && !strings.Contains(raw, "#") && !strings.HasSuffix(u.Host, ":")
}

func validEndpoint(raw string, reserved string) bool {
	u, e := url.Parse(raw)
	if e != nil || !validProviderURL(raw, u) {
		return false
	}
	query, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return false
	}
	for name := range strings.FieldsSeq(reserved) {
		if query.Has(name) {
			return false
		}
	}
	return true
}
func domain(v string) bool {
	if len(v) > 253 || !strings.Contains(v, ".") {
		return false
	}
	for part := range strings.SplitSeq(v, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, c := range part {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}
func validOIDC(v OIDCConfig) bool {
	if !validIssuer(v.Issuer) || v.ClientID == "" || len(v.ClientID) > 255 || strings.IndexFunc(v.ClientID, unicode.IsControl) >= 0 || !claimName.MatchString(v.NameClaim) || !claimName.MatchString(v.GroupClaim) || len(v.GroupRoles) < 1 || len(v.GroupRoles) > 64 || len(v.AllowedDomains) > 64 || len(v.Scopes) > 32 || !slices.Contains(v.Scopes, "openid") {
		return false
	}
	for _, sc := range v.Scopes {
		if sc == "" || len(sc) > 128 || strings.IndexFunc(sc, func(r rune) bool { return r < 0x21 || r > 0x7e || r == '"' || r == '\\' }) >= 0 {
			return false
		}
	}
	for name, role := range v.GroupRoles {
		if name == "" || len(name) > 160 || strings.IndexFunc(name, unicode.IsControl) >= 0 || rank(role) < 0 {
			return false
		}
	}
	for _, d := range v.AllowedDomains {
		if !domain(d) {
			return false
		}
	}
	return true
}
func (s *Service) editOIDC(t *store.AuthTx, old oidcState, m map[string]json.RawMessage, now time.Time) (OIDCView, error) {
	var zero OIDCView
	if len(m) == 0 {
		return zero, validation("oidc_invalid", "oidc")
	}
	if enabled, ok := field(m, "enabled", false); !ok {
		return zero, validation("oidc_invalid", "enabled")
	} else if !enabled && len(m) == 1 && m["enabled"] != nil {
		v, e := t.Setting("auth.local_login_enabled")
		if e != nil {
			return zero, e
		}
		if v != "true" {
			return zero, deny(409, "oidc_not_verified")
		}
		if old.Config.Enabled {
			old.Config.Enabled = false
			old.Generation = token()
			old.Verified = false
			old.VerifiedAdmins = nil
			if e = t.InvalidateOIDC(now); e != nil {
				return zero, e
			}
			if e = old.save(t); e != nil {
				return zero, e
			}
		}
		return old.view(), nil
	}
	next := defaultsOIDC()
	clean := make(map[string]json.RawMessage, len(m))
	for k, v := range m {
		if !strings.Contains(" "+OIDCFields+" ", " "+k+" ") || string(v) == "null" {
			return zero, validation("oidc_invalid", k)
		}
		if k != "client_secret" {
			clean[k] = v
		}
	}
	b, _ := json.Marshal(clean)
	if e := json.Unmarshal(b, &next); e != nil {
		return zero, validation("oidc_invalid", "oidc")
	}
	for i, v := range next.AllowedDomains {
		next.AllowedDomains[i] = strings.ToLower(strings.TrimSpace(v))
	}
	if !validOIDC(next) {
		return zero, validation("oidc_invalid", "oidc")
	}
	local, e := t.Setting("auth.local_login_enabled")
	if e != nil {
		return zero, e
	}
	if local != "true" {
		return zero, deny(409, "oidc_not_verified")
	}
	secret := old.Secret
	if _, present := m["client_secret"]; present {
		pw, ok := field(m, "client_secret", "")
		if !ok || pw == "" || len(pw) > 4096 {
			return zero, validation("oidc_invalid", "client_secret")
		}
		p := secrets.New([]byte(pw))
		defer p.Wipe()
		secret, e = secrets.Seal(s.key, store.OIDCSecretPurpose, 0, p)
		if e != nil {
			return zero, e
		}
	} else if old.Config.Issuer != next.Issuer || old.Config.ClientID != next.ClientID {
		secret = ""
	}
	if secret == "" {
		return zero, validation("oidc_invalid", "client_secret")
	}
	st := oidcState{Format: 1, Generation: token(), Config: next, Secret: secret}
	if e = t.InvalidateOIDC(now); e != nil {
		return zero, e
	}
	return st.view(), st.save(t)
}
func checkDisableLocal(t *store.AuthTx) error {
	st, e := readOIDC(t)
	if e != nil {
		return e
	}
	if !st.Config.Enabled || !st.Verified || len(st.VerifiedAdmins) == 0 {
		return deny(409, "oidc_not_verified")
	}
	active, e := t.HasVerifiedOIDCAdminExcept(0)
	if e != nil {
		return e
	}
	if !active {
		return deny(409, "oidc_not_verified")
	}
	return nil
}
func (s *Service) settings(t *store.AuthTx, a access, op string, in Input) (Result, error) {
	var r Result
	if a.u.Role != store.RoleAdmin {
		return r, deny(403, "forbidden")
	}
	if op == "settings.get" {
		v, e := settings(t)
		r.Data = v
		return r, e
	}
	if op == "settings.oidc.get" || op == "settings.oidc.put" {
		v, e := readOIDC(t)
		if e != nil {
			return r, e
		}
		if op == "settings.oidc.get" {
			r.Data = v.view()
			return r, nil
		}
		if e = a.requireStep(); e != nil {
			return r, e
		}
		r.Data, e = s.editOIDC(t, v, in.Identity, a.now)
		return r, e
	}
	if e := a.requireStep(); e != nil {
		return r, e
	}
	if len(in.Identity) == 0 {
		return r, validation("setting_invalid", "settings")
	}
	for k, v := range in.Identity {
		if b, ok := keyRanges[k]; ok {
			n, ok := field(in.Identity, k, 0)
			if !ok || n < b[0] || n > b[1] {
				return r, validation("setting_invalid", k)
			}
		} else if k == "auth.require_2fa" || k == "auth.local_login_enabled" {
			b, ok := field(in.Identity, k, false)
			if !ok {
				return r, validation("setting_invalid", k)
			}
			if k == "auth.require_2fa" {
				changed, e := t.SetMFAEnrollment(b)
				if e != nil {
					return r, e
				}
				r.Clear = changed
				continue
			}
			if !b {
				if e := checkDisableLocal(t); e != nil {
					return r, e
				}
			}
		} else {
			return r, validation("setting_invalid", k)
		}
		if e := t.SetSettingJSON(k, v); e != nil {
			return r, e
		}
	}
	v, e := settings(t)
	r.Data = v
	return r, e
}
func (s *Service) PruneAudit(ctx context.Context) error {
	v, ok, e := s.db.GetSetting(ctx, "retention.audit_days")
	if e != nil {
		return e
	}
	days := 365
	if ok {
		days, e = strconv.Atoi(string(v))
		if e != nil || days < 30 || days > 3650 {
			return errors.New("invalid audit retention")
		}
	}
	return s.db.PruneAudit(ctx, s.now().UTC().AddDate(0, 0, -days))
}
