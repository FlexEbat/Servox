package auth

import (
	"encoding/json"
	"servox/internal/store"
	"testing"
	"time"
)

func TestS2_4OnlyCompletedMFAResetsEntryFailures(t *testing.T) {
	l := fixture(t)
	u := l.account("partial", store.RoleViewer)
	_, _, codes := l.enroll(u)
	ctx := t.Context()
	if e := l.db.RegisterLoginFailure(ctx, u.ID, 3, 1, time.Time{}); e != nil {
		t.Fatal(e)
	}
	pre, e := l.Login(ctx, Client{IP: "127.0.0.1"}, u.Username, samplePW)
	if e != nil || pre.Pre == "" {
		t.Fatal(e)
	}
	v := l.read(u.ID)
	if v.Failures != 3 || v.Level != 1 {
		t.Fatal("password alone erased MFA account failure history")
	}
	if _, e = l.Second(ctx, Client{IP: "127.0.0.1"}, pre.Pre, codes[0]); e != nil {
		t.Fatal(e)
	}
	v = l.read(u.ID)
	if v.Failures != 0 || v.Level != 0 {
		t.Fatal("completed login did not clear failures")
	}
}
func TestS2_7PolicyShorteningHidesExpiredSessions(t *testing.T) {
	l := fixture(t)
	u := l.account("shorten", store.RoleViewer)
	session, _, _ := l.enroll(u)
	if e := l.db.PutSetting(t.Context(), "session.idle_minutes", json.RawMessage("1440")); e != nil {
		t.Fatal(e)
	}
	l.clock.Advance(90 * time.Minute)
	if e := l.db.PutSetting(t.Context(), "session.absolute_hours", json.RawMessage("1")); e != nil {
		t.Fatal(e)
	}
	l.denied(session, "me", Input{}, "unauthenticated")
	fresh := l.session(l.read(u.ID))
	rows := l.do(fresh, "sessions", Input{}).Data.(map[string]any)["items"].([]store.Session)
	if len(rows) != 1 || !rows[0].Current {
		t.Fatalf("expected just the current, still-valid session: %d", len(rows))
	}
}
