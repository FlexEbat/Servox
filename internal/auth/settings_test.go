package auth

import (
	"encoding/json"
	"servox/internal/store"
	"strings"
	"testing"
	"time"
)

func attrs(fields map[string]any) Input {
	m := map[string]json.RawMessage{}
	for k, v := range fields {
		b, _ := json.Marshal(v)
		m[k] = b
	}
	return Input{Identity: m}
}
func elevated(l *lab) (store.User, string) {
	u := l.account("owner", store.RoleAdmin)
	r, seed, _ := l.enroll(u)
	l.clock.Advance(30 * time.Second)
	l.do(r, "step", Input{Password: samplePW, Code: l.otp(seed)})
	return u, r
}
func TestS3_11SecuritySettingsAreAtomicAndRequireStep(t *testing.T) {
	l := fixture(t)
	u, r := elevated(l)
	notElevated := l.session(u)
	in := attrs(map[string]any{"retention.audit_days": 30, "session.idle_minutes": 5})
	l.denied(notElevated, "settings.patch", in, "step_up_required")
	l.do(r, "settings.patch", in)
	l.denied(r, "settings.patch", attrs(map[string]any{"retention.audit_days": 40, "session.idle_minutes": 4}), "setting_invalid")
	l.denied(r, "settings.patch", attrs(map[string]any{"auth.local_login_enabled": false}), "oidc_not_verified")
	out := l.do(r, "settings.get", Input{})
	b, _ := json.Marshal(out.Data)
	if !strings.Contains(string(b), "\"retention.audit_days\":30") || strings.Contains(string(b), "client_secret") {
		t.Fatal("settings not atomic or public projection unsafe")
	}
	v := l.account("reader", store.RoleViewer)
	rs, _, _ := l.enroll(v)
	l.denied(rs, "settings.get", Input{}, "forbidden")
}
