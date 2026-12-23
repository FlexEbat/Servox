package auth

import (
	"encoding/json"
	"servox/internal/secrets"
	"servox/internal/store"
	"strings"
	"testing"
	"time"
)

func TestS3_11SecuritySettingsRejectPartialOrUnknownConfiguration(t *testing.T) {
	l := fixture(t)
	_, r := elevated(l)
	makeIDP(l)
	v := l.do(r, "settings.oidc.put", oidcEdit(true)).Data.(OIDCView)
	if !v.Enabled || v.Verified {
		t.Fatal("new configuration unexpectedly verified")
	}
	l.denied(r, "settings.oidc.put", attrs(map[string]any{"issuer": "https://another.invalid"}), "oidc_invalid")
	old := l.do(r, "settings.oidc.get", Input{}).Data.(OIDCView)
	if !old.Enabled || old.Issuer != v.Issuer {
		t.Fatal("an incomplete edit disabled the provider")
	}
	for _, in := range []Input{Input{}, attrs(map[string]any{"enabled": "false"}), attrs(map[string]any{"enabled": true, "other": 2}), attrs(map[string]any{"issuer": nil, "enabled": false}), attrs(map[string]any{"scopes": true, "enabled": true})} {
		l.denied(r, "settings.oidc.put", in, "oidc_invalid")
	}
	for _, tc := range []struct {
		k string
		v any
	}{{"issuer", "http://identity.invalid"}, {"name_claim", "bad name"}, {"client_id", "a\n"}, {"group_roles", map[string]string{"group": "nobody"}}, {"group_roles", map[string]string{"": "admin"}}, {"scopes", []string{"profile"}}, {"scopes", []string{"openid", "bad scope"}}, {"allowed_email_domains", []string{"no-dot"}}, {"allowed_email_domains", []string{"bad-.invalid"}}, {"allowed_email_domains", []string{"bad!.invalid"}}, {"client_secret", ""}, {"client_secret", false}} {
		in := oidcEdit(true)
		in.Identity[tc.k] = attrs(map[string]any{"v": tc.v}).Identity["v"]
		l.denied(r, "settings.oidc.put", in, "oidc_invalid")
	}
	unchanged := oidcEdit(true)
	delete(unchanged.Identity, "client_secret")
	v = l.do(r, "settings.oidc.put", unchanged).Data.(OIDCView)
	if !v.HasSecret {
		t.Fatal("absent replacement cleared existing secret")
	}
	unchanged.Identity["client_id"] = json.RawMessage("\"new-client\"")
	l.denied(r, "settings.oidc.put", unchanged, "oidc_invalid")
	l.denied(r, "settings.patch", Input{}, "setting_invalid")
	l.denied(r, "settings.patch", attrs(map[string]any{"auth.require_2fa": 0}), "setting_invalid")
	l.denied(r, "settings.patch", attrs(map[string]any{"setting.unknown": 2}), "setting_invalid")
	notFresh := l.session(l.read(1))
	l.denied(notFresh, "settings.oidc.put", oidcEdit(false), "step_up_required")
	if _, e := l.TestOIDC(t.Context(), r, func() (Input, error) { return Input{}, nil }); e != nil {
		t.Fatal(e)
	}
	l.denied(r, "settings.patch", attrs(map[string]any{"auth.local_login_enabled": false}), "oidc_not_verified")
	l.do(r, "settings.oidc.put", attrs(map[string]any{"enabled": false}))
	l.do(r, "settings.oidc.put", attrs(map[string]any{"enabled": false}))
	local, federated, e := l.LoginMethods(t.Context())
	if e != nil || !local || federated {
		t.Fatal("wrong public login options")
	}
	if e = l.db.PutSetting(t.Context(), "oidc", json.RawMessage("{\"old_format\":true}")); e != nil {
		t.Fatal(e)
	}
	local, federated, e = l.LoginMethods(t.Context())
	if e != nil || !local || federated {
		t.Fatal("unsupported provider caused local lockout")
	}
	_, e = l.as(r, "settings.oidc.put", oidcEdit(true))
	if e == nil {
		t.Fatal("unknown configuration overwritten")
	}
	for _, raw := range []string{"1", "1.5", "false"} {
		if e = l.db.PutSetting(t.Context(), "retention.audit_days", json.RawMessage(raw)); e != nil {
			t.Fatal(e)
		}
		if e = l.PruneAudit(t.Context()); e == nil {
			t.Fatal("malformed retention accepted")
		}
	}
	if e = l.db.PutSetting(t.Context(), "retention.audit_days", json.RawMessage("30")); e != nil {
		t.Fatal(e)
	}
	if e = l.PruneAudit(t.Context()); e != nil {
		t.Fatal(e)
	}
}
func TestS3_9ConfigurationRejectsUnknownAdministrativeState(t *testing.T) {
	l := fixture(t)
	_, r := elevated(l)
	p := makeIDP(l)
	l.do(r, "settings.oidc.put", oidcEdit(true))
	x, state := p.start("", false)
	res, e := p.finish(x, state)
	if e != nil {
		t.Fatal(e)
	}
	u := l.do(res.Session, "me", Input{}).Data.(map[string]any)["user"].(store.UserView)
	l.do(r, "settings.patch", attrs(map[string]any{"auth.local_login_enabled": false}))
	l.denied(r, "settings.oidc.put", attrs(map[string]any{"enabled": false}), "oidc_not_verified")
	l.denied(r, "settings.oidc.put", oidcEdit(true), "oidc_not_verified")
	if _, e = l.LocalAdmin(t.Context(), "enable-local-login", u.Username); MapError(e).Code != "conflict_state" {
		t.Fatal("wrong recovery actor")
	}
	if _, e = l.LocalAdmin(t.Context(), "enable-local-login", "owner"); e != nil {
		t.Fatal(e)
	}
	if x, e := l.BeginOIDC(t.Context(), Client{}, r, true, "/settings"); e == nil || x.URL != "" {
		t.Fatal("local session allowed to start OIDC step")
	}
	old := l.key
	l.key = secrets.New([]byte{1})
	_, e = l.as(r, "settings.oidc.put", oidcEdit(true))
	if e == nil {
		t.Fatal("credential sealing error ignored")
	}
	l.key = old
	for _, destination := range []string{"https://other.invalid", strings.Repeat("x", 700)} {
		x, e := l.BeginOIDC(t.Context(), Client{IP: "192.0.2.45"}, "", false, destination)
		if e != nil {
			t.Fatal(e)
		}
		if x.URL == "" || x.Cookie == "" {
			t.Fatal("missing local state")
		}
	}
	l.tx(func(tx *store.AuthTx) error {
		var st oidcState
		var e error
		st, e = readOIDC(tx)
		if e != nil {
			return e
		}
		st.VerifiedAdmins = []int64{9999}
		return st.save(tx)
	})
	l.denied(r, "settings.patch", attrs(map[string]any{"auth.local_login_enabled": false}), "oidc_not_verified")
	l.clock.Advance(10 * time.Minute)
	if _, _, e = l.FinishOIDC(t.Context(), Client{}, x.Cookie, state, "synthetic-code"); e == nil {
		t.Fatal("expired state accepted")
	}
}
