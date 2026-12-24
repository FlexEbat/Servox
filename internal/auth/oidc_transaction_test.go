package auth

import (
	"encoding/json"
	"servox/internal/store"
	"strings"
	"testing"
	"time"
)

func TestS3_9IdentityCompletionIsAtomicAcrossProviderChangesAndStorageErrors(t *testing.T) {
	for _, mode := range []string{"malformed-config", "changed-config", "bad-oidc-user", "bad-local-user", "create-user", "save-login", "issue-session", "save-provider", "bad-policy", "unmapped-new", "closed-provisioning", "disabled", "different-user", "invalid-display", "bad-session", "expired-session", "elevate-session", "retire-session", "last-admin", "last-admin-again", "last-admin-write", "purge-pre", "issue-pre", "untrusted-step", "finish-claimed-flow"} {
		t.Run(mode, func(t *testing.T) {
			l := fixture(t)
			_, admin := elevated(l)
			p := makeIDP(l)
			trust := mode != "purge-pre" && mode != "issue-pre" && mode != "untrusted-step"
			cfg := oidcEdit(trust)
			if mode == "closed-provisioning" {
				cfg.Identity["auto_create"] = json.RawMessage("false")
			}
			l.do(admin, "settings.oidc.put", cfg)
			ctx := t.Context()
			existing := map[string]bool{"bad-oidc-user": true, "disabled": true, "different-user": true, "bad-session": true, "expired-session": true, "elevate-session": true, "retire-session": true, "last-admin": true, "last-admin-again": true, "last-admin-write": true, "purge-pre": true, "issue-pre": true, "untrusted-step": true}
			var raw string
			var uid int64
			step := mode == "bad-session" || mode == "expired-session" || mode == "elevate-session" || mode == "different-user" || mode == "untrusted-step"
			if existing[mode] {
				if mode == "untrusted-step" {
					l.do(admin, "settings.patch", attrs(map[string]any{"auth.require_2fa": false}))
				}
				x, state := p.start("", false)
				r, e := p.finish(x, state)
				if e != nil {
					t.Fatal(e)
				}
				raw = r.Session
				uid = l.do(raw, "me", Input{}).Data.(map[string]any)["user"].(store.UserView).ID
				if mode == "purge-pre" || mode == "issue-pre" {
					en := l.do(raw, "enroll", Input{}).Data.(Enrollment)
					raw = l.do(raw, "enable", Input{Code: l.otp(en.Key)}).Session
					if e = l.db.AuthTransaction(ctx, func(tx *store.AuthTx) error {
						return tx.PutPre("expired-fixture", store.PreSession{UserID: uid, Expires: l.now().Add(-time.Hour).Unix()})
					}); e != nil {
						t.Fatal(e)
					}
				}
			}
			if mode == "retire-session" || mode == "unmapped-new" {
				p.groups = []string{"unmapped"}
			}
			if strings.HasPrefix(mode, "last-admin") {
				l.do(admin, "settings.patch", attrs(map[string]any{"auth.local_login_enabled": false}))
				if mode == "last-admin-again" {
					p.groups = []string{"unmapped"}
					x, state := p.start("", false)
					if _, e := p.finish(x, state); e == nil {
						t.Fatal("unmapped control")
					}
				}
				p.groups = []string{"readers"}
			}
			if mode == "invalid-display" {
				p.editClaims = func(m map[string]any) { m["preferred_username"] = strings.Repeat("x", 280) }
			}
			st, v, peer := p.prepared(raw, step)
			id, e := l.verifiedID(ctx, peer, st, v, "synthetic-code")
			if e != nil {
				t.Fatal("positive protocol control", e)
			}
			native := true
			code := ""
			switch mode {
			case "malformed-config":
				e = l.db.PutSetting(ctx, "oidc", json.RawMessage("true"))
			case "changed-config":
				l.do(admin, "settings.oidc.put", oidcEdit(trust))
				native = false
				code = "conflict_state"
			case "bad-policy":
				e = l.db.PutSetting(ctx, "auth.require_2fa", json.RawMessage("1"))
			case "unmapped-new", "closed-provisioning", "invalid-display", "last-admin", "last-admin-again":
				native = false
				code = "forbidden"
			case "disabled":
				user := l.read(uid)
				u := firstProfile(user.Username)
				l.tx(func(tx *store.AuthTx) error { _, _, er := tx.UpdateUser(user, u, user.Role, true, l.now()); return er })
				native = false
				code = "forbidden"
			case "different-user":
				v.UserID++
				native = false
				code = "forbidden"
			case "expired-session":
				// Expire the original session, not the ten-minute callback claim.
				l.tx(func(tx *store.AuthTx) error { return tx.TouchSession(v.Session, l.now().Add(-2*time.Hour)) })
				native = false
				code = "unauthenticated"
			case "untrusted-step":
				native = false
				code = "step_up_required"
			case "last-admin-write":
				e = l.fault("retire-session")
			default:
				e = l.fault(mode)
			}
			if e != nil {
				t.Fatal("fixture setup", e)
			}
			out, next, e := l.finishIdentity(ctx, Client{IP: "192.0.2.3"}, st, v, id)
			if e == nil || out.Session != "" || out.Pre != "" || next != "" {
				t.Fatalf("failed %s received authentication or navigation", mode)
			}
			if native {
				if MapError(e).Status != 500 {
					t.Fatalf("expected storage rejection for %s: %v", mode, e)
				}
			} else {
				wantCode(t, e, code)
			}
			if mode == "last-admin" || mode == "last-admin-again" {
				l.denied(raw, "me", Input{}, "unauthenticated")
			}
			if mode == "issue-session" || mode == "save-provider" || mode == "save-login" {
				if _, exists, er := l.db.GetUserByUsername(ctx, "oidc-"+digest(id.Issuer + "\x00" + id.Subject)[:24]); er != nil || exists {
					t.Fatal("issuer account creation survived rollback", er)
				}
			}
		})
	}
}
func TestS3_9FlowRegistrationFailsClosed(t *testing.T) {
	for _, mode := range []string{"purge-logins", "record-attempt", "limited", "bad-start-config", "bad-after-discovery", "bad-callback-config", "bad-test-config", "step-expired"} {
		t.Run(mode, func(t *testing.T) {
			l := fixture(t)
			_, r := elevated(l)
			p := makeIDP(l)
			ctx := t.Context()
			l.do(r, "settings.oidc.put", oidcEdit(true))
			c := Client{IP: "192.0.2.31"}
			read := func() (Input, error) { return Input{}, nil }
			var e error
			switch mode {
			case "purge-logins":
				_, e = l.db.BumpLoginAttempt(ctx, "fixture", l.now().Add(-time.Hour))
				if e == nil {
					e = l.fault(mode)
				}
			case "record-attempt":
				e = l.fault(mode)
			case "limited":
				for range 10 {
					_, e = l.db.BumpLoginAttempt(ctx, "oidc:"+c.IP, l.now())
					if e != nil {
						break
					}
				}
			case "bad-start-config", "bad-test-config":
				e = l.db.PutSetting(ctx, "oidc", json.RawMessage("true"))
			case "bad-after-discovery", "step-expired":
				before := func() {
					if mode == "step-expired" {
						l.clock.Advance(6 * time.Minute)
					} else if er := l.db.PutSetting(ctx, "oidc", json.RawMessage("true")); er != nil {
						t.Fatal(er)
					}
				}
				p.duringDiscovery = before
			case "bad-callback-config":
				x, state := p.start("", false)
				if er := l.db.PutSetting(ctx, "oidc", json.RawMessage("true")); er != nil {
					t.Fatal(er)
				}
				out, _, er := l.FinishOIDC(ctx, c, x.Cookie, state, "synthetic-code")
				if er == nil || out.Session != "" {
					t.Fatal("unknown callback configuration")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			if mode == "bad-test-config" || mode == "step-expired" {
				out, er := l.TestOIDC(ctx, r, read)
				if er == nil || out.Data != nil {
					t.Fatal("discovery advertised false success")
				}
				return
			}
			ans, er := l.BeginOIDC(ctx, c, "", false, "/settings")
			if er == nil || ans.Cookie != "" || ans.URL != "" {
				t.Fatal("failed begin gave usable state")
			}
			if mode == "limited" && MapError(er).Status != 429 {
				t.Fatal(er)
			}
		})
	}
}
