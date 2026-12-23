package auth

import (
	"encoding/json"
	"net/http"
	"net/url"
	"servox/internal/netguard/inprocess"
	"servox/internal/store"
	"strconv"
	"testing"
	"time"
)

func TestOIDCVerificationRegressions(t *testing.T) {
	t.Run("BUG-33: every active administrator verified for the current provider counts", func(t *testing.T) {
		l := fixture(t)
		_, local := elevated(l)
		p := makeIDP(l)
		l.do(local, "settings.oidc.put", oidcEdit(true))
		login := func(subject string) string {
			t.Helper()
			p.subject = subject
			x, state := p.start("", false)
			r, e := p.finish(x, state)
			if e != nil {
				t.Fatal(e)
			}
			u := l.do(r.Session, "me", Input{}).Data.(map[string]any)["user"].(store.UserView)
			return strconv.FormatInt(u.ID, 10)
		}
		login("previous-generation")
		switchOff := attrs(map[string]any{"auth.local_login_enabled": false})
		l.do(local, "settings.oidc.put", oidcEdit(true))
		l.denied(local, "settings.patch", switchOff, "oidc_not_verified")
		first, second := login("first-current"), login("second-current")
		disabled := true
		l.do(local, "users.patch", Input{ID: second, Disabled: &disabled})
		l.do(local, "settings.patch", switchOff)
		l.denied(local, "users.patch", Input{ID: first, Disabled: &disabled}, "last_admin")
		l.denied(local, "users.delete", Input{ID: first}, "last_admin")
		l.do(local, "settings.patch", attrs(map[string]any{"auth.local_login_enabled": true}))
		l.do(local, "settings.oidc.put", oidcEdit(true))
		l.denied(local, "settings.patch", switchOff, "oidc_not_verified")
	})
	t.Run("BUG-34: static endpoint queries survive discovery and a complete exchange", func(t *testing.T) {
		l := fixture(t)
		_, admin := elevated(l)
		p := makeIDP(l)
		l.do(admin, "settings.oidc.put", oidcEdit(true))
		endpoints := map[string]string{
			"authorization_endpoint": inprocess.Origin + "/authorize?tenant=example&label=a%26b",
			"token_endpoint":         inprocess.Origin + "/token?tenant=example",
			"jwks_uri":               inprocess.Origin + "/keys?tenant=example",
		}
		seen := map[string]int{}
		l.guard = inprocess.Provider{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/openid-configuration" {
				w.Header().Set("Content-Type", "application/json")
				m := map[string]any{"issuer": inprocess.Origin, "id_token_signing_alg_values_supported": []string{"ES256"}}
				for k, v := range endpoints {
					m[k] = v
				}
				if e := json.NewEncoder(w).Encode(m); e != nil {
					t.Fatal(e)
				}
				return
			}
			if q := r.URL.Query(); len(q) != 1 || q.Get("tenant") != "example" {
				t.Fatal("wrong endpoint query")
			}
			seen[r.URL.Path]++
			p.serve(w, r)
		})}
		x, state := p.start("", false)
		u, e := url.Parse(x.URL)
		if e != nil || u.Query().Get("tenant") != "example" || u.Query().Get("label") != "a&b" || len(u.Query()["state"]) != 1 || state == "" {
			t.Fatal("wrong authorization query")
		}
		r, e := p.finish(x, state)
		if e != nil || r.Session == "" || seen["/keys"] != 1 || seen["/token"] != 1 {
			t.Fatal("exchange did not retain endpoint parameters", e)
		}
		for _, bad := range []struct{ field, suffix string }{
			{"authorization_endpoint", "&%73tate=example"}, {"authorization_endpoint", "&nonce=x"}, {"token_endpoint", "&code_verifier=x"}, {"jwks_uri", "#fragment"}, {"jwks_uri", "&bad=%xx"},
		} {
			old := endpoints[bad.field]
			endpoints[bad.field] += bad.suffix
			_, e = l.TestOIDC(t.Context(), admin, func() (Input, error) { return Input{}, nil })
			wantCode(t, e, "outbound_denied")
			endpoints[bad.field] = old
		}
		if validIssuer(inprocess.Origin + "?tenant=example") {
			t.Fatal("issuer accepted a query")
		}
	})
	for _, phase := range []string{"provider callback", "local second factor"} {
		t.Run("BUG-35: observed expiry stays retired after policy relaxation at "+phase, func(t *testing.T) {
			l := fixture(t)
			_, admin := elevated(l)
			p := makeIDP(l)
			trust := phase == "provider callback"
			l.do(admin, "settings.oidc.put", oidcEdit(trust))
			x, state := p.start("", false)
			session, e := p.finish(x, state)
			if e != nil {
				t.Fatal(e)
			}
			var seed string
			if !trust {
				en := l.do(session.Session, "enroll", Input{}).Data.(Enrollment)
				seed = en.Key
				session = l.do(session.Session, "enable", Input{Code: l.otp(seed)})
			}
			l.clock.Advance(7 * time.Minute)
			p.authTime = l.now().Unix()
			x, state = p.start(session.Session, true)
			var pre string
			if !trust {
				pending, err := p.finish(x, state)
				if err != nil || pending.Pre == "" || !pending.PreserveSession {
					t.Fatal("second factor did not preserve the active session", err)
				}
				pre = pending.Pre
			}
			policy := func(value string) {
				t.Helper()
				if err := l.db.PutSetting(t.Context(), "session.idle_minutes", json.RawMessage(value)); err != nil {
					t.Fatal(err)
				}
			}
			policy("5")
			if trust {
				_, e = p.finish(x, state)
			} else {
				_, e = l.Second(t.Context(), Client{}, pre, l.otp(seed))
			}
			wantCode(t, e, "unauthenticated")
			policy("60")
			l.denied(session.Session, "me", Input{}, "unauthenticated")
			l.tx(func(tx *store.AuthTx) error {
				_, exists, err := tx.GetSession(digest(session.Session))
				if exists {
					t.Fatal("expired session remained on disk")
				}
				return err
			})
		})
	}
}

func TestStepSessionOwnerAndStorage(t *testing.T) {
	t.Run("BUG-35: do not retire a different owner or mask a write failure", func(t *testing.T) {
		l := fixture(t)
		u := l.account("owner", store.RoleOperator)
		raw := l.session(u)
		l.clock.Advance(7 * time.Minute)
		p := Policies{Idle: 5, Absolute: 12}
		l.tx(func(tx *store.AuthTx) error {
			if _, ok, e := liveStepSession(tx, digest(raw), u.ID+1, p, l.now()); e != nil || ok {
				t.Fatal("wrong owner treated as valid", e)
			}
			if _, exists, e := tx.GetSession(digest(raw)); e != nil || !exists {
				t.Fatal("another owner's session was removed", e)
			}
			if _, ok, e := liveStepSession(tx, "absent", u.ID, p, l.now()); e != nil || ok {
				t.Fatal("missing session treated as valid", e)
			}
			return nil
		})
		if e := l.fault("retire-session"); e != nil {
			t.Fatal(e)
		}
		l.tx(func(tx *store.AuthTx) error {
			if _, ok, e := liveStepSession(tx, digest(raw), u.ID, p, l.now()); e == nil || ok {
				t.Fatal("retirement storage error was hidden")
			}
			return nil
		})
	})
}
