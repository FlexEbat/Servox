package auth

import (
	"encoding/json"
	"regexp"
	"servox/internal/store"
	"strconv"
	"strings"
	"testing"
	"time"
)

func tokenForm(name, role string, ips ...string) Input {
	a, _ := json.Marshal(ips)
	if ips == nil {
		a = []byte("[]")
	}
	return Input{Identity: map[string]json.RawMessage{"name": json.RawMessage(strconv.Quote(name)), "role": json.RawMessage(strconv.Quote(role)), "ip_allowlist": a}}
}
func TestS3_6TokenIssuanceExpiryAndScope(t *testing.T) {
	l := fixture(t)
	u := l.account("demo", store.RoleViewer)
	rs, _, _ := l.enroll(u)
	l.denied(rs, "tokens.create", tokenForm("over", "admin"), "forbidden")
	in := tokenForm("office", "viewer", "192.0.2.0/28")
	v := l.do(rs, "tokens.create", in).Data.(IssuedToken)
	if !regexp.MustCompile("^svx_[A-Za-z0-9_-]{43}$").MatchString(v.Token) || v.Item.Prefix != v.Token[:8] || v.Item.ExpiresAt != stampTime(l.now().Add(90*24*time.Hour)) {
		t.Fatal("invalid issued metadata")
	}
	read := func() (Input, error) { return Input{}, nil }
	if _, e := l.Bearer(t.Context(), v.Token, "192.0.2.1", "me", read); e != nil {
		t.Fatal(e)
	}
	if _, e := l.Bearer(t.Context(), v.Token, "192.0.2.32", "me", read); MapError(e).Status != 401 {
		t.Fatal(e)
	}
	l.denied(rs, "tokens.create", in, "token_name_taken")
	in = tokenForm("exp", "viewer")
	in.Identity["expires_at"] = json.RawMessage(strconv.Quote(l.now().Add(366 * 24 * time.Hour).Format(time.RFC3339)))
	l.denied(rs, "tokens.create", in, "token_invalid")
	in.Identity["expires_at"] = json.RawMessage(strconv.Quote(l.now().Add(time.Minute).Format(time.RFC3339)))
	exp := l.do(rs, "tokens.create", in).Data.(IssuedToken)
	l.clock.Advance(time.Minute)
	if _, e := l.Bearer(t.Context(), exp.Token, "192.0.2.1", "me", read); MapError(e).Status != 401 {
		t.Fatal(e)
	}
	l.do(rs, "tokens.delete", Input{ID: strconv.FormatInt(v.Item.ID, 10)})
	if _, e := l.Bearer(t.Context(), v.Token, "192.0.2.1", "me", read); MapError(e).Status != 401 {
		t.Fatal(e)
	}
}
func TestS3_7TokenLeastPrivilegeAndTouch(t *testing.T) {
	l := fixture(t)
	u := l.account("owner", store.RoleAdmin)
	rs, seed, _ := l.enroll(u)
	l.denied(rs, "tokens.create", tokenForm("deploy", "operator"), "step_up_required")
	l.clock.Advance(30 * time.Second)
	l.do(rs, "step", Input{Password: samplePW, Code: l.otp(seed)})
	v := l.do(rs, "tokens.create", tokenForm("deploy", "operator")).Data.(IssuedToken)
	read := func() (Input, error) { return Input{}, nil }
	for _, op := range []string{"tokens.create", "tokens.delete", "users.list", "settings.patch", "step", "audit.list"} {
		if _, e := l.Bearer(t.Context(), v.Token, "192.0.2.2", op, func() (Input, error) { t.Fatal("unauthorized body consumed"); return Input{}, nil }); MapError(e).Status != 403 {
			t.Fatalf("%s: %v", op, e)
		}
	}
	used := func() string {
		l.t.Helper()
		var at string
		l.tx(func(tx *store.AuthTx) error {
			v, ok, e := tx.TokenByHash(digest(v.Token))
			if !ok {
				t.Fatal("token not found")
			}
			at = v.LastUsedAt
			return e
		})
		return at
	}
	for i, delta := range []time.Duration{0, 30 * time.Second, 30 * time.Second} {
		l.clock.Advance(delta)
		was := used()
		if _, e := l.Bearer(t.Context(), v.Token, "192.0.2.2", "me", read); e != nil {
			t.Fatal(e)
		}
		if (used() == was) != (i == 1) {
			t.Fatalf("minute throttle iteration %d", i)
		}
	}
	b, _ := json.Marshal(l.do(rs, "tokens.list", Input{}).Data)
	if strings.Contains(string(b), v.Token) || strings.Contains(string(b), digest(v.Token)) {
		t.Fatal("list exposes bearer material")
	}
}
