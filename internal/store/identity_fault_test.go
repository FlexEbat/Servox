package store_test

import (
	"encoding/json"
	"errors"
	"servox/internal/audit"
	"servox/internal/auth"
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/internal/validate"
	"strconv"
	"testing"
	"time"
)

func TestS3_11StorageErrorsCannotGrantTokensOrChangeSettings(t *testing.T) {
	for _, op := range []string{"audit.append", "audit.verify", "audit.prune", "audit.list", "tokens.create", "tokens.list", "tokens.delete", "bearer.audit", "settings.get", "settings.patch", "settings.oidc.put", "settings.oidc.disable", "local-login", "local-user", "issuer.create", "issuer.revoke", "issuer.reserve", "login-methods", "disable-local", "oidc-browser", "oidc-bearer", "protect-issuer-admin", "local-create", "owner-enrollment", "panel-enrollment"} {
		t.Run(op, func(t *testing.T) {
			fault := errors.New("fixture statement refused")
			run := func(t *testing.T, when int) (int, error) {
				t.Helper()
				active, count := false, 0
				db := store.AuthFaultFixture(t, func(q string) error {
					if active {
						count++
						if count == when {
							return fault
						}
					}
					return nil
				})
				ctx := t.Context()
				key := secrets.New(make([]byte, 32))
				defer key.Wipe()
				svc := auth.New(db, key)
				const session = "synthetic-fault-session"
				const bearer = "svx_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
				const issuer = "https://identity.invalid"
				now := time.Now()
				var id int64
				if e := db.AuthTransaction(ctx, func(tx *store.AuthTx) error {
					u, e := tx.CreateUser(store.NewUser{Profile: validate.UserInput{Username: "owner", Locale: "ru", Theme: "system", Timezone: "UTC"}, Role: store.RoleAdmin}, now)
					if e != nil {
						return e
					}
					id = u.ID
					if e = tx.SetSeed(id, "fixture-enabled", true, -1); e != nil {
						return e
					}
					if _, e = tx.CreateToken(store.APIToken{UserID: id, Name: "owned", Role: store.RoleAdmin, Prefix: bearer[:8], Allow: []string{}, ExpiresAt: now.Add(time.Hour).Format(time.RFC3339Nano)}, hashText(bearer)); e != nil {
						return e
					}
					return tx.CreateSession(store.Session{ID: hashText(session), UserID: id, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), StepUpUntil: now.Add(time.Minute)})
				}); e != nil {
					t.Fatal(e)
				}
				record := audit.Record{Action: "fixture", ActorType: "system", At: now.Format(time.RFC3339Nano), Result: "ok"}
				if op == "audit.verify" || op == "audit.prune" || op == "audit.list" || op == "bearer.audit" {
					if _, e := db.AppendAudit(ctx, record); e != nil {
						t.Fatal(e)
					}
				}
				makeInput := func(values map[string]any) auth.Input {
					m := map[string]json.RawMessage{}
					for k, v := range values {
						b, e := json.Marshal(v)
						if e != nil {
							t.Fatal(e)
						}
						m[k] = b
					}
					return auth.Input{Identity: m, Page: store.Page{Limit: 12}, ID: "1"}
				}
				cfg := makeInput(map[string]any{"enabled": true, "issuer": issuer, "client_id": "test-app", "client_secret": "synthetic-provider-only", "group_roles": map[string]string{"owners": "admin"}})
				if op == "settings.oidc.disable" {
					if _, e := svc.Protected(ctx, session, "settings.oidc.put", func() (auth.Input, error) { return cfg, nil }); e != nil {
						t.Fatal(e)
					}
				}
				if op == "disable-local" || op == "oidc-browser" || op == "oidc-bearer" || op == "protect-issuer-admin" {
					if e := db.AuthTransaction(ctx, func(tx *store.AuthTx) error {
						u, e := tx.CreateOIDC(validate.UserInput{Username: "federated", Locale: "ru", Timezone: "UTC", Theme: "system"}, store.RoleAdmin, issuer, "existing-subject", now)
						if e != nil {
							return e
						}
						saved := map[string]any{"format": 1, "generation": "fixture-generation", "verified": true, "verified_admin": u.ID, "config": map[string]any{"issuer": issuer, "enabled": true, "trust_idp_mfa": true}}
						if op == "protect-issuer-admin" {
							other, e := tx.CreateOIDC(validate.UserInput{Username: "second-federated", Locale: "ru", Timezone: "UTC", Theme: "system"}, store.RoleAdmin, issuer, "second-subject", now)
							if e != nil {
								return e
							}
							delete(saved, "verified_admin")
							saved["verified_admins"] = []int64{u.ID, other.ID}
							if e = tx.SetSettingJSON("auth.local_login_enabled", json.RawMessage("false")); e != nil {
								return e
							}
						}
						metadata, e := json.Marshal(saved)
						if e != nil {
							return e
						}
						if e = tx.SetSettingJSON("oidc", metadata); e != nil {
							return e
						}
						if _, e = tx.CreateToken(store.APIToken{UserID: u.ID, Name: "federated", Role: store.RoleAdmin, Allow: []string{}, ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}, hashText("svx_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE")); e != nil {
							return e
						}
						return tx.CreateSession(store.Session{ID: hashText("oidc-session"), UserID: u.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)})
					}); e != nil {
						t.Fatal(e)
					}
				}
				action := func(v auth.Input) func() (auth.Input, error) { return func() (auth.Input, error) { return v, nil } }
				active = true
				ev := auth.AuditContext(ctx, "fixture.change", "", "192.0.2.3")
				var e error
				switch op {
				case "audit.append":
					_, e = db.AppendAudit(ctx, record)
				case "audit.verify":
					_, e = db.VerifyAuditChain(ctx)
				case "audit.prune":
					e = db.PruneAudit(ctx, now.Add(time.Hour))
				case "audit.list":
					_, _, e = db.ListAudit(ctx, audit.Filter{}, store.Page{Limit: 1})
				case "tokens.create":
					_, e = svc.Protected(ev, session, op, action(makeInput(map[string]any{"name": "new", "role": "admin"})))
				case "tokens.list", "tokens.delete", "settings.get":
					_, e = svc.Protected(ev, session, op, action(makeInput(nil)))
				case "bearer.audit":
					_, e = svc.Bearer(ctx, bearer, "192.0.2.6", "audit.verify", action(makeInput(nil)))
				case "settings.patch":
					_, e = svc.Protected(ev, session, op, action(makeInput(map[string]any{"retention.audit_days": 50})))
				case "settings.oidc.put":
					_, e = svc.Protected(ev, session, op, action(cfg))
				case "settings.oidc.disable":
					_, e = svc.Protected(ev, session, "settings.oidc.put", action(makeInput(map[string]any{"enabled": false})))
				case "owner-enrollment":
					_, e = svc.LocalAdmin(ctx, "mfa-enrollment", "optional")
				case "panel-enrollment":
					_, e = svc.Protected(ev, session, "settings.patch", action(makeInput(map[string]any{"auth.require_2fa": false})))
				case "local-create":
					_, e = svc.LocalAdmin(auth.LocalAuditContext(ctx, "create"), "create", "additional")
				case "local-login", "local-user":
					name := ""
					if op == "local-user" {
						name = "owner"
					}
					_, e = svc.LocalAdmin(auth.LocalAuditContext(ctx, "enable-local-login"), "enable-local-login", name)
				case "issuer.create", "issuer.revoke", "issuer.reserve":
					e = db.AuthTransaction(ctx, func(tx *store.AuthTx) error {
						switch op {
						case "issuer.create":
							_, e := tx.CreateOIDC(validate.UserInput{Username: "newuser", Locale: "ru", Timezone: "UTC", Theme: "system"}, store.RoleViewer, issuer, "new-subject", now)
							return e
						case "issuer.revoke":
							return tx.RevokeIdentity(id, now)
						default:
							return tx.ReserveFlow("test-flow", now.Add(time.Hour).Unix(), now.Unix())
						}
					})
				case "disable-local":
					_, e = svc.Protected(ev, session, "settings.patch", action(makeInput(map[string]any{"auth.local_login_enabled": false})))
				case "oidc-browser":
					_, e = svc.Protected(ev, "oidc-session", "me", action(makeInput(nil)))
				case "oidc-bearer":
					_, e = svc.Bearer(ctx, "svx_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE", "192.0.2.6", "me", action(makeInput(nil)))
				case "protect-issuer-admin":
					e = db.AuthTransaction(ctx, func(tx *store.AuthTx) error {
						u, _, e := tx.GetUserByUsername("federated")
						if e != nil {
							return e
						}
						_, _, e = tx.UpdateUser(u, validate.UserInput{Username: u.Username, Locale: "ru", Timezone: "UTC", Theme: "system"}, store.RoleViewer, false, now)
						return e
					})
				case "login-methods":
					_, _, e = svc.LoginMethods(ctx)
				}
				active = false
				return count, e
			}
			n, e := run(t, 0)
			if e != nil || n == 0 {
				t.Fatal("baseline", n, e)
			}
			for i := 1; i <= n; i++ {
				t.Run(strconv.Itoa(i), func(t *testing.T) {
					_, e := run(t, i)
					if !errors.Is(e, fault) {
						t.Fatalf("fault not propagated: %s %d: %v", op, i, e)
					}
				})
			}
		})
	}
}
