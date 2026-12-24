package auth

import (
	"encoding/json"
	"servox/internal/audit"
	"servox/internal/store"
	"testing"
)

func TestOwnerMFAEnrollmentPolicy(t *testing.T) {
	l := fixture(t)
	ctx := t.Context()
	set := func(mode string) {
		t.Helper()
		if _, e := l.LocalAdmin(ctx, "mfa-enrollment", mode); e != nil {
			t.Fatal(e)
		}
	}
	login := func(u store.User) Result {
		t.Helper()
		r, e := l.Login(ctx, Client{}, u.Username, samplePW)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	owner := l.account("policy-owner", store.RoleAdmin)
	enrolled := l.account("policy-enrolled", store.RoleAdmin)
	viewer := l.account("policy-viewer", store.RoleViewer)
	enrolledSession, _, codes := l.enroll(enrolled)
	initial := login(owner).Session
	l.denied(initial, "servers.list", Input{}, "step_up_required")
	pre := login(enrolled).Pre
	if pre == "" {
		t.Fatal("missing initial second-factor challenge")
	}
	l.tx(func(tx *store.AuthTx) error {
		if e := tx.ReserveFlow("fixture-reservation", l.now().Unix()+120, l.now().Unix()); e != nil {
			return e
		}
		return tx.PutPre("fixture-rate-window", store.PreSession{UserID: owner.ID, Expires: l.now().Unix() + 120, Attempts: 4})
	})
	set("optional")
	l.denied(initial, "me", Input{}, "unauthenticated")
	l.denied(enrolledSession, "me", Input{}, "unauthenticated")
	if _, e := l.Second(ctx, Client{}, pre, codes[0]); e == nil {
		t.Fatal("old half-login survived policy change")
	}
	l.tx(func(tx *store.AuthTx) error {
		p, ok, e := tx.GetPre("fixture-rate-window")
		if e != nil || !ok || p.Attempts != 4 {
			t.Fatal("factor attempt limit changed", e)
		}
		ok, e = tx.ConsumeFlow("fixture-reservation", l.now().Unix())
		if ok {
			t.Fatal("OIDC reservation survived policy change")
		}
		return e
	})
	_, e := l.Login(ctx, Client{}, owner.Username, "invalid password")
	wantCode(t, e, "invalid_credentials")
	ordinary := login(owner)
	if ordinary.Session == "" || ordinary.Pre != "" {
		t.Fatal("unenrolled login")
	}
	l.do(ordinary.Session, "servers.list", Input{})
	l.denied(ordinary.Session, "settings.patch", attrs(map[string]any{"auth.require_2fa": true}), "step_up_required")
	l.denied(login(viewer).Session, "users.list", Input{}, "forbidden")
	if r := login(enrolled); r.Pre == "" || r.Session != "" {
		t.Fatal("enabled factor was skipped")
	} else if second, e := l.Second(ctx, Client{}, r.Pre, codes[0]); e != nil || second.Session == "" {
		t.Fatal("retained recovery code could not finish login", e)
	}
	set("optional")
	l.do(ordinary.Session, "servers.list", Input{})
	set("required")
	l.denied(ordinary.Session, "me", Input{}, "unauthenticated")
	l.denied(login(owner).Session, "servers.list", Input{}, "step_up_required")
	l.tx(func(tx *store.AuthTx) error {
		for action, want := range map[string]int{"admin.mfa_enrollment_optional": 2, "admin.mfa_enrollment_required": 1} {
			events, n, e := tx.ListAudit(audit.Filter{Action: action}, store.Page{Limit: 10})
			if e != nil || n != want || len(events) != want {
				t.Fatal("policy audit count", n, e)
			}
			for _, event := range events {
				if event.ActorType != "system" || event.ActorName != "cli" || event.Result != "ok" {
					t.Fatal("incomplete owner audit")
				}
			}
		}
		v, e := tx.VerifyAuditChain()
		if !v.OK {
			t.Fatal("unverifiable owner actions")
		}
		return e
	})
}

func TestOwnerMFAEnrollmentRollback(t *testing.T) {
	for _, fault := range []string{"audit-write", "retire-session", "purge-pre"} {
		t.Run(fault, func(t *testing.T) {
			l := fixture(t)
			owner := l.account("policy-owner", store.RoleAdmin)
			old := l.session(owner)
			l.tx(func(tx *store.AuthTx) error {
				return tx.PutPre("pending", store.PreSession{UserID: owner.ID, Binding: "fixture", Expires: l.now().Unix() + 60})
			})
			if e := l.fault(fault); e != nil {
				t.Fatal(e)
			}
			if _, e := l.LocalAdmin(t.Context(), "mfa-enrollment", "optional"); e == nil {
				t.Fatal("partial policy change succeeded")
			}
			l.denied(old, "servers.list", Input{}, "step_up_required")
			l.tx(func(tx *store.AuthTx) error {
				val, e := tx.Setting("auth.require_2fa")
				if val != "true" || e != nil {
					t.Fatal("policy changed", e)
				}
				_, ok, e := tx.GetPre("pending")
				if !ok {
					t.Fatal("pending challenge lost")
				}
				return e
			})
		})
	}
}

func TestMFAEnrollmentFailClosed(t *testing.T) {
	l := fixture(t)
	ctx := t.Context()
	l.account("owner", store.RoleAdmin)
	_, e := l.LocalAdmin(ctx, "mfa-enrollment", "no")
	wantCode(t, e, "setting_invalid")
	if e = l.db.PutSetting(ctx, "auth.require_2fa", json.RawMessage(`"no"`)); e != nil {
		t.Fatal(e)
	}
	if _, e = l.LocalAdmin(ctx, "mfa-enrollment", "optional"); e == nil {
		t.Fatal("invalid stored policy overwritten")
	}
}
func TestMFAEnrollmentRejectsInFlightIdentity(t *testing.T) {
	l := fixture(t)
	ctx := t.Context()
	_, admin := elevated(l)
	p := makeIDP(l)
	l.do(admin, "settings.oidc.put", oidcEdit(true))
	st, flow, peer := p.prepared("", false)
	id, e := l.verifiedID(ctx, peer, st, flow, "synthetic-code")
	if e != nil {
		t.Fatal(e)
	}
	r := l.do(admin, "settings.patch", attrs(map[string]any{"auth.require_2fa": false}))
	if !r.Clear {
		t.Fatal("policy transition did not clear cookies")
	}
	l.denied(admin, "me", Input{}, "unauthenticated")
	out, _, e := l.finishIdentity(ctx, Client{}, st, flow, id)
	wantCode(t, e, "invalid_credentials")
	if out.Session != "" || out.Pre != "" {
		t.Fatal("revoked exchange established a session")
	}
	start, state := p.start("", false)
	fresh, e := p.finish(start, state)
	if e != nil || fresh.Session == "" {
		t.Fatal("new OIDC flow failed", e)
	}
}
