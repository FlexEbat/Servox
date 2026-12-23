package auth

import (
	"servox/internal/store"
	"testing"
	"time"
)

func TestS3_10UntrustedProviderNeedsLocalSecondFactorForElevation(t *testing.T) {
	l := fixture(t)
	_, admin := elevated(l)
	p := makeIDP(l)
	l.do(admin, "settings.oidc.put", oidcEdit(false))
	x, state := p.start("", false)
	r, e := p.finish(x, state)
	if e != nil {
		t.Fatal(e)
	}
	m := l.do(r.Session, "me", Input{}).Data.(map[string]any)
	oidcUser := m["user"].(store.UserView)
	l.denied(admin, "settings.patch", attrs(map[string]any{"auth.local_login_enabled": false}), "oidc_not_verified")
	en := l.do(r.Session, "enroll", Input{}).Data.(Enrollment)
	r = l.do(r.Session, "enable", Input{Code: l.otp(en.Key)})
	olds := r.Session
	l.do(admin, "settings.patch", attrs(map[string]any{"auth.local_login_enabled": false}))
	if _, e = l.LocalAdmin(t.Context(), "enable-local-login", ""); e != nil {
		t.Fatal(e)
	}
	l.clock.Advance(30 * time.Second)
	x, state = p.start("", false)
	r, e = p.finish(x, state)
	if e != nil || r.Pre == "" || r.Session != "" || r.PreserveSession {
		t.Fatal("local second factor omitted")
	}
	r, e = l.Second(t.Context(), Client{IP: "192.0.2.31"}, r.Pre, l.otp(en.Key))
	if e != nil || r.Session == "" {
		t.Fatal("second factor did not complete")
	}
	active := r.Session
	l.clock.Advance(30 * time.Second)
	p.authTime = l.now().Unix()
	x, state = p.start(active, true)
	r, e = p.finish(x, state)
	if e != nil || r.Pre == "" || !r.PreserveSession {
		t.Fatal("issuer alone elevated weak trust")
	}
	l.denied(active, "settings.patch", attrs(map[string]any{"retention.audit_days": 50}), "step_up_required")
	r, e = l.Second(t.Context(), Client{IP: "192.0.2.31"}, r.Pre, l.otp(en.Key))
	if e != nil || r.Session != "" || !r.ClearPre {
		t.Fatal("step should elevate only the existing session", e)
	}
	l.do(active, "settings.patch", attrs(map[string]any{"retention.audit_days": 50}))
	l.denied(olds, "settings.patch", attrs(map[string]any{"retention.audit_days": 50}), "step_up_required")
	p.groups = nil
	x, state = p.start("", false)
	if _, e = p.finish(x, state); e == nil {
		t.Fatal("unmapped identity admitted")
	}
	l.denied(active, "me", Input{}, "unauthenticated")
	if l.read(oidcUser.ID).PasswordHash != "" {
		t.Fatal("missing role caused a local credential to be stored")
	}
}
