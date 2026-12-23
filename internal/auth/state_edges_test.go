package auth

import (
	"encoding/json"
	"errors"
	"servox/internal/secrets"
	"servox/internal/store"
	"strings"
	"testing"
	"time"
)

func TestS2_8FactorFailureWindowsAndInputBoundaries(t *testing.T) {
	l := fixture(t)
	u := l.account("owner", store.RoleAdmin)
	r, _, codes := l.enroll(u)
	ctx := t.Context()
	for range 5 {
		l.denied(r, "step", Input{Password: "sample mismatch", Code: "invalid"}, "invalid_credentials")
	}
	l.denied(r, "step", Input{Password: samplePW, Code: codes[0]}, "rate_limited")
	l.clock.Advance(5 * time.Minute)
	l.do(r, "step", Input{Password: samplePW, Code: codes[0]})
	l.denied(r, "password", Input{Password: samplePW, NewPassword: "short"}, "password_too_short")
	l.denied(r, "users.reset", Input{ID: "1", Password: "short"}, "password_too_short")
	l.denied(r, "users.create", Input{Username: "another", Password: "short"}, "password_too_short")
	l.denied(r, "users.create", Input{Username: "?"}, "username_invalid")
	v := "invalid"
	l.denied(r, "users.patch", Input{ID: "1", Role: &v}, "role_invalid")
	v = strings.Repeat("x", 65)
	l.denied(r, "profile", Input{DisplayName: &v}, "display_name_too_long")
	l.denied(r, "unknown", Input{ID: "1"}, "not_found")
	l.clock.Advance(5 * time.Minute)
	v = "viewer"
	l.denied(r, "users.patch", Input{ID: "1", Role: &v}, "step_up_required")
	l.denied(r, "users.delete", Input{ID: "1"}, "step_up_required")
	e := errors.New("invalid request fixture")
	if _, got := l.Protected(ctx, r, "me", func() (Input, error) { return Input{}, e }); !errors.Is(got, e) {
		t.Fatal(got)
	}
	if MapError(e).Status != 500 || deny(401, "unauthenticated").Error() != "unauthenticated" {
		t.Fatal("error mapping")
	}
	if v := clip("🙂🙂🙂", 2); v != "🙂🙂" {
		t.Fatal(v)
	}
	l.tx(func(tx *store.AuthTx) error {
		if _, e := resetPassword(tx, store.User{UserView: store.UserView{AuthSource: "oidc"}}, "", l.now()); e == nil {
			t.Fatal("OIDC password reset")
		}
		_, e := l.users(tx, access{u: store.User{UserView: store.UserView{Role: store.RoleViewer}}}, "users.list", Input{})
		wantCode(t, e, "forbidden")
		return nil
	})
	l.do(r, "step", Input{Password: samplePW, Code: codes[1]})
	l.do(r, "disable", Input{})
	l.denied(r, "me", Input{}, "unauthenticated")
}
func TestS2_6MalformedEnrollmentAndPepperFailClosed(t *testing.T) {
	l := fixture(t)
	ctx := t.Context()
	u := l.account("unsafeinput", store.RoleViewer)
	r := l.session(u)
	bad := New(l.db, secrets.New(nil))
	bad.now = l.now
	if _, e := bad.Protected(ctx, r, "enroll", func() (Input, error) { return Input{}, nil }); e == nil {
		t.Fatal("invalid key accepted")
	}
	large := l.account(strings.Repeat("x", 7952), store.RoleViewer)
	if _, e := l.as(l.session(large), "enroll", Input{}); e == nil {
		t.Fatal("invalid QR payload accepted")
	}
	l.do(r, "enroll", Input{})
	l.denied(r, "enable", Input{Code: "invalid"}, "totp_invalid")
	l.tx(func(tx *store.AuthTx) error { return tx.SetSeed(u.ID, "damaged", false, -1) })
	if _, e := l.as(r, "enable", Input{}); !errors.Is(e, secrets.ErrDecrypt) {
		t.Fatal(e)
	}
	l.tx(func(tx *store.AuthTx) error {
		if e := l.factor(tx, u, "code", l.now()); e == nil {
			t.Fatal("unenrolled factor")
		}
		u.TOTPEnabled = true
		u.SecretEnc = "broken"
		if e := l.factor(tx, u, "123456", l.now()); !errors.Is(e, secrets.ErrDecrypt) {
			t.Fatal(e)
		}
		return tx.ReplaceRecoveryCodes(u.ID, []string{"one synthetic digest"})
	})
	l.tx(func(tx *store.AuthTx) error {
		if _, e := l.pepper(tx); !errors.Is(e, secrets.ErrDecrypt) {
			t.Fatal("missing verification key not refused")
		}
		if e := l.factor(tx, u, "ABCDEFGHIJ", l.now()); !errors.Is(e, secrets.ErrDecrypt) {
			t.Fatal(e)
		}
		return nil
	})
}
func TestS2_7MalformedPoliciesFailClosed(t *testing.T) {
	l := fixture(t)
	for _, v := range []struct{ k, value string }{{"auth.require_2fa", `"true"`}, {"auth.local_login_enabled", "null"}, {"session.idle_minutes", "1"}, {"session.idle_minutes", "1441"}, {"session.absolute_hours", "169"}, {"session.absolute_hours", `"odd"`}} {
		if e := l.db.PutSetting(t.Context(), v.k, json.RawMessage(v.value)); e != nil {
			t.Fatal(e)
		}
		l.tx(func(tx *store.AuthTx) error {
			if _, e := policies(tx); e == nil {
				t.Fatal("accepted invalid stored policy", v)
			}
			return nil
		})
		val := "true"
		if strings.HasPrefix(v.k, "session.") {
			val = "60"
		}
		if e := l.db.PutSetting(t.Context(), v.k, json.RawMessage(val)); e != nil {
			t.Fatal(e)
		}
	}
	if e := l.db.PutSetting(t.Context(), "auth.require_2fa", json.RawMessage("false")); e != nil {
		t.Fatal(e)
	}
	u := l.account("optional", store.RoleViewer)
	r := l.session(u)
	l.do(r, "sessions", Input{})
	if e := l.db.PutSetting(t.Context(), "auth.local_login_enabled", json.RawMessage("false")); e != nil {
		t.Fatal(e)
	}
	_, e := l.Login(t.Context(), Client{IP: "127.0.0.1"}, u.Username, samplePW)
	wantCode(t, e, "invalid_credentials")
}
