package auth

import (
	"encoding/json"
	"servox/internal/store"
	"testing"
	"time"
)

func TestS2_10ForcedPasswordChangeRequiresADifferentValue(t *testing.T) {
	t.Run("BUG-25: a temporary password cannot clear its own restriction", func(t *testing.T) {
		l := fixture(t)
		u := l.account("temporary", store.RoleViewer)
		l.tx(func(tx *store.AuthTx) error { return tx.SetPassword(u.ID, u.PasswordHash, true, "", l.now()) })
		a, b := l.session(u), l.session(u)
		l.clock.Advance(time.Minute)
		_, err := l.as(a, "password", Input{Password: samplePW, NewPassword: samplePW})
		f := MapError(err)
		if f == nil || f.Status != 400 || f.Code != "password_unchanged" || f.Field != "new_password" {
			t.Fatal("unchanged password was not rejected as a field error")
		}
		got := l.read(u.ID)
		if !got.MustChangePassword || got.PasswordHash != u.PasswordHash {
			t.Fatal("rejected change wrote the account")
		}
		for _, raw := range []string{a, b} {
			v, ok, e := l.db.GetSession(t.Context(), digest(raw))
			if e != nil || !ok || !v.LastSeenAt.Before(l.now()) {
				t.Fatal("rejected change modified a session")
			}
		}
		l.denied(a, "sessions", Input{}, "step_up_required")
		l.do(a, "password", Input{Password: samplePW, NewPassword: samplePW + " changed"})
		if l.read(u.ID).MustChangePassword {
			t.Fatal("distinct new password did not release the restriction")
		}
		l.denied(b, "me", Input{}, "unauthenticated")
	})
}

func TestS2_7ObservedExpiryIsIrreversible(t *testing.T) {
	t.Run("BUG-28: shortening then relaxing policy never restores a retired session", func(t *testing.T) {
		for _, tc := range []struct {
			name, key, short, wide string
			advance                time.Duration
		}{{"idle", "session.idle_minutes", "5", "1440", 6 * time.Minute}, {"absolute", "session.absolute_hours", "1", "168", 61 * time.Minute}} {
			t.Run(tc.name, func(t *testing.T) {
				l := fixture(t)
				u := l.account("expired", store.RoleViewer)
				set := func(key, v string) {
					t.Helper()
					if e := l.db.PutSetting(t.Context(), key, json.RawMessage(v)); e != nil {
						t.Fatal(e)
					}
				}
				set("auth.require_2fa", "false")
				set("session.idle_minutes", "1440")
				set("session.absolute_hours", "168")
				direct, listed := l.session(u), l.session(u)
				l.clock.Advance(tc.advance)
				set(tc.key, tc.short)
				l.denied(direct, "me", Input{}, "unauthenticated")
				fresh := l.session(u)
				items := l.do(fresh, "sessions", Input{}).Data.(map[string]any)["items"].([]store.Session)
				if len(items) != 1 || !items[0].Current {
					t.Fatal("expired sessions appeared in the list")
				}
				set(tc.key, tc.wide)
				for _, raw := range []string{direct, listed} {
					l.denied(raw, "me", Input{}, "unauthenticated")
					if _, ok, e := l.db.GetSession(t.Context(), digest(raw)); e != nil || ok {
						t.Fatal("expired credential was not retired")
					}
				}
				l.do(fresh, "me", Input{})
			})
		}
	})
}
func TestS2_6EnrollmentDoesNotGrantOptionalPasswordChange(t *testing.T) {
	t.Run("BUG-29: password is an exception only during a forced password change", func(t *testing.T) {
		l := fixture(t)
		u := l.account("wizard", store.RoleViewer)
		s := l.session(u)
		in := Input{Password: samplePW, NewPassword: samplePW + " new"}
		l.do(s, "me", Input{})
		l.denied(s, "password", in, "step_up_required")
		if l.read(u.ID).PasswordHash != u.PasswordHash {
			t.Fatal("password changed outside enrollment wizard")
		}
		l.tx(func(tx *store.AuthTx) error { return tx.SetPassword(u.ID, u.PasswordHash, true, "", l.now()) })
		s = l.session(u)
		l.denied(s, "enroll", Input{}, "step_up_required")
		l.do(s, "password", in)
		l.denied(s, "password", Input{Password: in.NewPassword, NewPassword: samplePW}, "step_up_required")
		l.do(s, "enroll", Input{})
		l.do(s, "logout", Input{})
	})
}
