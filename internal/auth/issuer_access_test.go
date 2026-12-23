package auth

import (
	"encoding/json"
	"servox/internal/store"
	"strings"
	"testing"
	"time"
)

func TestS3_7InvalidAndRestrictedBearersNeverReadInput(t *testing.T) {
	l := fixture(t)
	u, r := elevated(l)
	good := l.do(r, "tokens.create", tokenForm("sample", "viewer")).Data.(IssuedToken)
	never := func() (Input, error) { t.Fatal("untrusted request reached data"); return Input{}, nil }
	for _, tok := range []string{"", "wrong", "svx_" + strings.Repeat("!", 43), "svx_" + strings.Repeat("A", 43)} {
		_, e := l.Bearer(t.Context(), tok, "192.0.2.3", "me", never)
		wantCode(t, e, "unauthenticated")
	}
	if e := l.fault("bad-token-time"); e != nil {
		t.Fatal(e)
	}
	if _, e := l.Bearer(t.Context(), good.Token, "192.0.2.3", "me", func() (Input, error) { return Input{}, nil }); e == nil {
		t.Fatal("invalid last-used timestamp accepted")
	}
	l.tx(func(tx *store.AuthTx) error { return tx.SetSeed(u.ID, "", false, -1) })
	if _, e := l.Bearer(t.Context(), good.Token, "192.0.2.3", "me", never); MapError(e).Code != "unauthenticated" {
		t.Fatal(e)
	}
	_, e := l.tokens(nil, access{}, "tokens.absent", Input{})
	wantCode(t, e, "not_found")
	_, e = l.settings(nil, access{u: store.User{UserView: store.UserView{Role: store.RoleViewer}}}, "settings.get", Input{})
	wantCode(t, e, "forbidden")
	_, e = l.auditRead(nil, access{}, "audit.list", Input{})
	wantCode(t, e, "forbidden")
}
func TestS3_10ProviderConfigurationAndTOTPStateAreRechecked(t *testing.T) {
	for _, mode := range []string{"broken-enroll", "save-enroll", "changed-before-request", "unknown-before-request", "broken-second", "missing-session", "bad-step-session", "fail-elevation", "fail-verification"} {
		t.Run(mode, func(t *testing.T) {
			l := fixture(t)
			_, admin := elevated(l)
			p := makeIDP(l)
			l.do(admin, "settings.oidc.put", oidcEdit(false))
			ctx := t.Context()
			x, state := p.start("", false)
			res, e := p.finish(x, state)
			if e != nil {
				t.Fatal(e)
			}
			en := l.do(res.Session, "enroll", Input{}).Data.(Enrollment)
			if mode == "broken-enroll" || mode == "save-enroll" {
				fault := "save-provider"
				if mode == "broken-enroll" {
					fault = "malformed-on-enroll"
				}
				if e = l.fault(fault); e != nil {
					t.Fatal(e)
				}
				out, e := l.as(res.Session, "enable", Input{Code: l.otp(en.Key)})
				if e == nil || out.Session != "" {
					t.Fatal("uncommitted enrollment issued a session")
				}
				return
			}
			res = l.do(res.Session, "enable", Input{Code: l.otp(en.Key)})
			active := res.Session
			if mode == "changed-before-request" || mode == "unknown-before-request" {
				v := json.RawMessage("{}")
				if mode == "unknown-before-request" {
					v = json.RawMessage("true")
				}
				if e = l.db.PutSetting(ctx, "oidc", v); e != nil {
					t.Fatal(e)
				}
				if _, e = l.as(active, "me", Input{}); e == nil {
					t.Fatal("changed issuer accepted")
				}
				return
			}
			l.clock.Advance(30 * time.Second)
			p.authTime = l.now().Unix()
			step := mode != "fail-verification"
			x, state = p.start(active, step)
			res, e = p.finish(x, state)
			if e != nil || res.Pre == "" {
				t.Fatal("no local challenge", e)
			}
			switch mode {
			case "broken-second":
				e = l.db.PutSetting(ctx, "oidc", json.RawMessage("true"))
			case "missing-session":
				l.do(active, "logout", Input{})
			case "bad-step-session":
				e = l.fault("bad-session")
			case "fail-elevation":
				e = l.fault("elevate-session")
			case "fail-verification":
				e = l.fault("save-provider")
			}
			if e != nil {
				t.Fatal(e)
			}
			out, e := l.Second(ctx, Client{IP: "192.0.2.4"}, res.Pre, l.otp(en.Key))
			if e == nil || out.Session != "" || out.ClearPre {
				t.Fatal("incomplete second factor claimed success")
			}
		})
	}
}
