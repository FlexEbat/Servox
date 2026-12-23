package auth

import (
	"encoding/json"
	"servox/internal/audit"
	"servox/internal/store"
	"strings"
	"testing"
)

func TestIdentityAuditAttribution(t *testing.T) {
	t.Run("BUG-36: role synchronization and CLI actions identify the affected account", func(t *testing.T) {
		l := fixture(t)
		_, local := elevated(l)
		p := makeIDP(l)
		l.do(local, "settings.oidc.put", oidcEdit(true))
		finish := func() (Result, error) {
			t.Helper()
			x, state := p.start("", false)
			ctx := AuditContext(t.Context(), "auth.oidc", "", "192.0.2.31")
			r, _, e := l.FinishOIDC(ctx, Client{IP: "192.0.2.31"}, x.Cookie, state, "synthetic-code")
			return r, e
		}
		session, e := finish()
		if e != nil {
			t.Fatal(e)
		}
		id := l.do(session.Session, "me", Input{}).Data.(map[string]any)["user"].(store.UserView).ID
		p.groups = []string{"readers"}
		if _, e = finish(); e != nil {
			t.Fatal(e)
		}
		createCtx := LocalAuditContext(t.Context(), "create")
		cliUser, e := l.LocalAdmin(createCtx, "create", "review-admin")
		if e != nil {
			t.Fatal(e)
		}
		if createCtx.Value(eventKey{}).(*eventInfo).record.EntityID != 0 {
			t.Fatal("generated ID leaked into the surrounding request's failure context")
		}
		localID := cliUser.Data.(map[string]any)["user"].(store.UserView).ID
		if _, e = l.LocalAdmin(LocalAuditContext(t.Context(), "unlock"), "unlock", "review-admin"); e != nil {
			t.Fatal(e)
		}
		for _, ex := range []struct {
			action, actor string
			id            int64
		}{{"user.role_changed", "user", id}, {"admin.create", "system", localID}, {"admin.unlock", "system", localID}} {
			events, n, e := l.db.ListAudit(t.Context(), audit.Filter{Action: ex.action}, store.Page{Limit: 10})
			if e != nil || n != 1 {
				t.Fatalf("expected one %s event, got %d: %v", ex.action, n, e)
			}
			item := events[0]
			if item.EntityType != "user" || item.EntityID != ex.id || item.ActorType != ex.actor || item.Result != "ok" {
				t.Fatalf("wrong attribution for %s", ex.action)
			}
			details, _ := json.Marshal(item.Details)
			if ex.actor == "system" {
				if item.ActorName != "cli" || item.ActorID != 0 || string(details) != "{}" {
					t.Fatal("CLI identity or projected details changed")
				}
			} else if item.ActorID != id || string(details) != "{\"new_role\":\"viewer\",\"old_role\":\"admin\"}" {
				t.Fatal("role transition lacks safe, canonical details")
			}
			b, _ := json.Marshal(item)
			if strings.Contains(string(b), cliUser.TemporaryPassword) || strings.Contains(string(b), "example-provider-credential") {
				t.Fatal("credential appeared in the audit envelope")
			}
		}
		if _, e = l.db.AppendAudit(t.Context(), audit.Record{Action: "user.role_changed", Details: audit.Details{OldRole: "arbitrary", NewRole: "viewer"}}); e == nil {
			t.Fatal("free-form role detail accepted")
		}
		v, e := l.db.VerifyAuditChain(t.Context())
		if e != nil || !v.OK {
			t.Fatal("audit no longer verifies", e)
		}
		if e = l.fault("audit-write"); e != nil {
			t.Fatal(e)
		}
		p.groups = []string{"staff"}
		if _, e = finish(); e == nil {
			t.Fatal("role change accepted without its journal entry")
		}
		if l.read(id).Role != store.RoleViewer {
			t.Fatal("unrecorded role change did not roll back")
		}
	})
}
