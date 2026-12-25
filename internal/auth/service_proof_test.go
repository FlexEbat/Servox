package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"servox/internal/audit"
	"servox/internal/secrets"
	"servox/internal/sshx"
	"servox/internal/store"
	"strings"
	"testing"
	"time"
)

type syntheticServiceProof struct {
	syntheticInspection
	enabled   bool
	account   string
	onAllowed func()
	runProof  func(context.Context, func(context.Context) error, func(context.Context, func(secrets.Secret) error) error) error
}

func (s *syntheticServiceProof) ServiceProofAllowed(a netip.AddrPort) bool {
	if s.onAllowed != nil {
		s.onAllowed()
	}
	return s.enabled && a == s.target
}
func (s *syntheticServiceProof) ServiceProofAccount() string { return s.account }
func (s *syntheticServiceProof) VerifyServiceKey(c context.Context, a netip.AddrPort, _ sshx.HostKey, _ string, before func(context.Context) error, use func(context.Context, func(secrets.Secret) error) error) error {
	if a != s.target {
		panic("different synthetic endpoint")
	}
	s.calls++
	return s.runProof(c, before, use)
}

func TestServiceProofAuthorizationAndAtomicObservation(t *testing.T) {
	for _, mode := range []string{"success", "unconfirmed", "no sign", "disabled", "policy denied", "policy changed before sign", "named", "root account", "legacy inspector", "wrong revision", "wrong digest", "unpinned", "mismatch existing", "wrong name", "missing name", "invalid digest", "invalid DTO", "invalid id", "input error", "lookup fault", "anonymous", "touch fault", "expired before dial", "revoked before dial", "revoked before sign", "stale before sign", "draft changed before sign", "expired before sign", "revoked after sign", "stale after sign", "canceled after intent", "audit fault", "proof write fault", "mismatch", "mismatch audit fault", "mismatch write fault", "limited", "busy", "network"} {
		t.Run(mode, func(t *testing.T) {
			l := fixture(t)
			u, session := elevated(l)
			host := "127.0.0.1"
			if mode == "named" {
				host = "fixture.example"
			}
			var card store.InventoryServer
			if mode == "unpinned" {
				card = hostKeyCard(l, host, 12222)
			} else {
				card, _ = pinnedTrustFixture(l, host)
			}
			addr := netip.MustParseAddrPort("127.0.0.1:12222")
			l.ConfigureHostKeyNames(map[string]netip.AddrPort{"fixture.example:12222": addr})
			fake := &syntheticServiceProof{syntheticInspection: syntheticInspection{target: addr}, enabled: mode != "disabled", account: "fixture"}
			if mode == "root account" {
				fake.account = "root"
			}
			l.hostKeys = fake
			if mode == "expired before dial" {
				fake.onAllowed = func() { fake.onAllowed = nil; l.clock.Advance(6 * time.Minute) }
			}
			if mode == "legacy inspector" {
				l.hostKeys = &fake.syntheticInspection
			}
			var draft store.ServiceKeyDraft
			l.tx(func(tx *store.AuthTx) error {
				d, e := tx.InventoryDetail(card.ID)
				if e != nil {
					return e
				}
				if mode == "unpinned" {
					draft.EndpointRevision = d.EndpointRevision
					draft.Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
					return nil
				}
				draft, e = tx.IssueServiceKeyDraft(card.ID, d.EndpointRevision, card.Name, l.key, l.now())
				if e == nil && mode == "mismatch existing" {
					_, e = tx.FlagHostKeyMismatch(card.ID, draft.EndpointRevision)
				}
				return e
			})
			if mode == "policy denied" {
				l.tx(func(tx *store.AuthTx) error {
					return tx.SetSettingJSON("ssh.deny_cidrs", json.RawMessage(`["127.0.0.0/8"]`))
				})
			}
			if mode == "touch fault" {
				if e := l.fault("touch-session"); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "lookup fault" {
				if e := l.fault("read-service-key-card"); e != nil {
					t.Fatal(e)
				}
			}
			get := func() store.ServiceKeyDraft {
				var d store.ServiceKeyDraft
				l.tx(func(tx *store.AuthTx) error { var e error; d, e = tx.ServiceKeyDraft(card.ID); return e })
				return d
			}
			revoke := func() {
				l.tx(func(tx *store.AuthTx) error { _, e := tx.DeleteSession(digest(session), u.ID); return e })
			}
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			fake.runProof = func(c context.Context, before func(context.Context) error, use func(context.Context, func(secrets.Secret) error) error) error {
				if mode == "revoked before dial" {
					revoke()
				}
				if mode == "canceled after intent" {
					cancel()
				}
				if e := before(c); e != nil {
					return e
				}
				switch mode {
				case "mismatch", "mismatch audit fault", "mismatch write fault":
					if mode == "mismatch write fault" {
						if e := l.fault("server-state-write"); e != nil {
							t.Fatal(e)
						}
					}
					if mode == "mismatch audit fault" {
						if e := l.fault("audit-write"); e != nil {
							t.Fatal(e)
						}
					}
					return sshx.ErrPinnedKeyMismatch
				case "unconfirmed":
					return sshx.ErrAccessRejected
				case "limited":
					return sshx.ErrAccessLimited
				case "busy":
					return sshx.ErrHostKeyBusy
				case "network":
					return errors.New("synthetic private peer text")
				case "no sign":
					return nil
				case "revoked before sign":
					revoke()
				case "expired before sign":
					l.clock.Advance(6 * time.Minute)
				case "policy changed before sign":
					l.tx(func(tx *store.AuthTx) error {
						return tx.SetSettingJSON("ssh.deny_cidrs", json.RawMessage(`["127.0.0.0/8"]`))
					})
				case "draft changed before sign":
					if e := l.fault("proof-draft-created"); e != nil {
						t.Fatal(e)
					}
				case "stale before sign":
					l.tx(func(tx *store.AuthTx) error {
						d, e := tx.InventoryDetail(card.ID)
						if e != nil {
							return e
						}
						m := d.ServerInput
						m.Description = "changed before signing"
						_, e = tx.SaveInventoryServer(card.ID, m, d.GroupID, l.now())
						return e
					})
				}
				if e := use(c, func(seed secrets.Secret) error {
					if len(seed.Reveal()) != 32 {
						t.Fatal("wrong draft")
					}
					return nil
				}); e != nil {
					return e
				}
				if mode == "revoked after sign" {
					revoke()
				}
				if mode == "stale after sign" {
					l.tx(func(tx *store.AuthTx) error {
						d, e := tx.InventoryDetail(card.ID)
						if e != nil {
							return e
						}
						m := d.ServerInput
						m.Description = "changed"
						_, e = tx.SaveInventoryServer(card.ID, m, d.GroupID, l.now())
						return e
					})
				}
				if mode == "audit fault" {
					if e := l.fault("audit-write"); e != nil {
						t.Fatal(e)
					}
				}
				if mode == "proof write fault" {
					if e := l.fault("proof-observation-write"); e != nil {
						t.Fatal(e)
					}
				}
				return nil
			}
			ctx := AuditContext(parent, "server.service_key_verify", "", "192.0.2.1")
			if mode == "anonymous" {
				session = ""
			}
			out, e := l.VerifyServiceKeyProof(ctx, session, func() (Input, error) {
				if mode == "anonymous" {
					t.Fatal("anonymous input read")
				}
				in := draftInput(l, card.ID, card.Name, draft.EndpointRevision, draft.Fingerprint)
				switch mode {
				case "wrong revision":
					in.Identity["endpoint_revision"] = []byte(`"` + strings.Repeat("a", 64) + `"`)
				case "wrong digest":
					in.Identity["expected_fingerprint"] = []byte(`"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`)
				case "wrong name":
					in.Identity["confirm_name"] = []byte(`"another"`)
				case "missing name":
					in.Identity["confirm_name"] = []byte(`""`)
				case "invalid digest":
					in.Identity["expected_fingerprint"] = []byte(`"bad"`)
				case "invalid DTO":
					delete(in.Identity, "endpoint_revision")
				case "invalid id":
					in.ID = "bad"
				case "input error":
					return in, validation("invalid_json", "")
				}
				return in, nil
			})
			want := ""
			switch mode {
			case "disabled", "policy denied", "policy changed before sign", "named", "root account", "legacy inspector":
				want = "outbound_denied"
			case "wrong revision", "wrong digest", "unpinned", "stale before sign", "draft changed before sign", "stale after sign":
				want = "conflict_state"
			case "wrong name", "missing name":
				want = "confirmation_required"
			case "invalid DTO", "input error":
				want = "invalid_json"
			case "invalid digest":
				want = "fingerprint_invalid"
			case "invalid id":
				want = "not_found"
			case "mismatch", "mismatch existing":
				want = "host_key_mismatch"
			case "anonymous", "revoked before dial", "revoked before sign", "revoked after sign":
				want = "unauthenticated"
			case "expired before sign", "expired before dial":
				want = "step_up_required"
			case "limited", "busy":
				want = "rate_limited"
			case "network":
				want = "hostkey_check_failed"
			}
			committed := mode == "success" || mode == "unconfirmed" || mode == "no sign"
			if committed {
				r, ok := out.Data.(store.ServiceProofObservation)
				expected := "unconfirmed"
				if mode == "success" {
					expected = "verified"
				}
				if e != nil || !ok || r.Outcome != expected {
					t.Fatal("wrong committed proof", e)
				}
				d := get()
				l.tx(func(tx *store.AuthTx) error {
					p, e := tx.ServiceProofObservation(card.ID, d, "fixture")
					if e != nil || p == nil || *p != r || d.EndpointRevision == draft.EndpointRevision {
						t.Fatal("wrong durable observation")
					}
					return e
				})
			} else {
				if want != "" {
					wantCode(t, e, want)
				} else if e == nil || MapError(e).Status != 500 {
					t.Fatal("failure escaped", mode, e)
				}
				if out.Data != nil {
					t.Fatal("failed proof returned data")
				}
				if mode != "lookup fault" && mode != "unpinned" {
					d := get()
					l.tx(func(tx *store.AuthTx) error {
						p, e := tx.ServiceProofObservation(card.ID, d, "fixture")
						if e != nil || p != nil {
							t.Fatal("failed proof published history")
						}
						return e
					})
				}
			}
			switch mode {
			case "disabled", "policy denied", "named", "root account", "legacy inspector", "wrong revision", "wrong digest", "unpinned", "mismatch existing", "wrong name", "missing name", "invalid digest", "invalid DTO", "invalid id", "input error", "lookup fault", "anonymous", "touch fault", "expired before dial":
				if fake.calls != 0 {
					t.Fatal("refusal contacted fixture")
				}
			}
			if mode == "canceled after intent" {
				if e = l.FailedAudit(ctx, 500); e != nil {
					t.Fatal(e)
				}
			}
			events, n, e := l.db.ListAudit(t.Context(), audit.Filter{Action: "server.service_key_verify"}, store.Page{Limit: 10})
			if e != nil {
				t.Fatal(e)
			}
			if committed || mode == "mismatch" || mode == "canceled after intent" {
				expected := "error"
				if mode == "success" {
					expected = "ok"
				}
				if n != 1 || events[0].ServerID != card.ID || events[0].EntityID != card.ID || events[0].Result != expected {
					t.Fatal("outcome has no atomic target audit", mode, n)
				}
			} else if n != 0 {
				t.Fatal("uncommitted outcome audit")
			}
		})
	}
}
