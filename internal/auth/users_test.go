package auth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"servox/internal/store"
	"testing"
)

func TestS2_10UserManagementAndProfiles(t *testing.T) {
	l := fixture(t)
	admin := l.account("manager", store.RoleAdmin)
	session, _, codes := l.enroll(admin)
	l.do(session, "step", Input{Password: samplePW, Code: codes[0]})
	fake := "other"
	l.denied(session, "users.create", Input{Username: "other", Role: &fake}, "role_invalid")
	l.denied(session, "users.create", Input{Username: "MaNaGeR"}, "username_taken")
	r := l.do(session, "users.create", Input{Username: "viewer"})
	obj := r.Data.(map[string]any)
	v := obj["user"].(store.UserView)
	if !v.MustChangePassword || v.Role != store.RoleViewer {
		t.Fatal("temporary user")
	}
	u := l.read(v.ID)
	target := fmt.Sprint(v.ID)
	own := fmt.Sprint(admin.ID)
	role := "viewer"
	yes := true
	for _, op := range []struct {
		path string
		in   Input
	}{{"users.delete", Input{ID: own}}, {"users.patch", Input{ID: own, Role: &role}}, {"users.patch", Input{ID: own, Disabled: &yes}}} {
		l.denied(session, op.path, op.in, "last_admin")
	}
	temp := l.session(u)
	l.denied(temp, "sessions", Input{}, "step_up_required")
	l.denied(temp, "enroll", Input{}, "step_up_required")
	l.do(temp, "password", Input{Password: obj["temporary_password"].(string), NewPassword: samplePW})
	l.do(temp, "enroll", Input{})
	list := l.do(session, "users.list", Input{})
	data, _ := json.Marshal(list.Data)
	if bytes.Contains(data, []byte("hash")) || bytes.Contains(data, []byte("secret")) || !bytes.Contains(data, []byte("viewer")) {
		t.Fatal("list leaks credentials or misses user")
	}
	l.do(session, "users.get", Input{ID: target})
	role = "operator"
	l.do(session, "users.patch", Input{ID: target, Role: &role})
	l.denied(temp, "me", Input{}, "unauthenticated")
	l.do(session, "users.patch", Input{ID: target, Disabled: &yes})
	_, e := l.Login(t.Context(), Client{IP: "127.0.0.1"}, u.Username, samplePW)
	wantCode(t, e, "invalid_credentials")
	l.do(session, "users.unlock", Input{ID: target})
	l.do(session, "users.reset", Input{ID: target})
	l.do(session, "users.factor", Input{ID: target})
	l.do(session, "users.delete", Input{ID: target})
	l.denied(session, "users.get", Input{ID: target}, "not_found")
	l.denied(session, "users.get", Input{ID: "01"}, "not_found")
	zone := "Europe/Amsterdam"
	theme := "dark"
	name := "Example"
	locale := "en"
	p := l.do(session, "profile", Input{DisplayName: &name, Timezone: &zone, Theme: &theme, Locale: &locale})
	if p.Data.(store.UserView).Timezone != zone {
		t.Fatal("profile update")
	}
	bad := "Local"
	l.denied(session, "profile", Input{Timezone: &bad}, "timezone_invalid")
	ss := l.do(session, "sessions", Input{}).Data.(map[string]any)["items"].([]store.Session)
	if len(ss) != 1 || !ss[0].Current {
		t.Fatalf("sessions: %d", len(ss))
	}
	other := l.account("somebody", store.RoleViewer)
	l.denied(session, "end-session", Input{ID: digest(l.session(other))}, "not_found")
	l.do(session, "end-session", Input{ID: ss[0].ID})
	l.denied(session, "me", Input{}, "unauthenticated")
}
