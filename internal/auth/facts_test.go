package auth

import (
	"context"
	"errors"
	"net/netip"
	"servox/internal/audit"
	"servox/internal/sshx"
	"servox/internal/store"
	"servox/internal/validate"
	"testing"
	"time"
)

type syntheticFacts struct {
	syntheticInspection
	enabled   bool
	runFacts  func(context.Context, func(context.Context) error) (validate.HostFacts, error)
	attempts  int
	onAllowed func()
}

func (s *syntheticFacts) FactsAllowed(a netip.AddrPort) bool {
	if s.onAllowed != nil {
		s.onAllowed()
	}
	return s.enabled && a == s.target
}
func (s *syntheticFacts) InspectFacts(ctx context.Context, a netip.AddrPort, _ sshx.HostKey, _ sshx.AccessCredentials, beforeDial, before func(context.Context) error) (validate.HostFacts, error) {
	if a != s.target {
		panic("different synthetic endpoint")
	}
	s.attempts++
	if e := beforeDial(ctx); e != nil {
		return validate.HostFacts{}, e
	}
	return s.runFacts(ctx, before)
}

func TestRecordedFactsAuthorizationAndAtomicAudit(t *testing.T) {
	for _, mode := range []string{"success", "disabled", "named", "wrong revision", "unpinned", "existing mismatch", "invalid DTO", "touch fault", "expired before dial", "stale before commit", "facts write fault", "mismatch write fault", "mismatch audit fault", "revoked before channel", "revoked before commit", "audit fault", "no callback", "bad projection", "mismatch", "authentication uncertainty", "credential", "limited", "busy", "peer error"} {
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
			target := netip.MustParseAddrPort("127.0.0.1:12222")
			l.ConfigureHostKeyNames(map[string]netip.AddrPort{"fixture.example:12222": target})
			fake := &syntheticFacts{syntheticInspection: syntheticInspection{target: target}, enabled: mode != "disabled"}
			l.hostKeys = fake
			f := validate.HostFacts{OSID: "debian", OSVersion: "12", Kernel: "6.1.0-42-amd64", Arch: "x86_64"}
			get := func() store.InventoryDetail {
				var d store.InventoryDetail
				l.tx(func(tx *store.AuthTx) error { var e error; d, e = tx.InventoryDetail(card.ID); return e })
				return d
			}
			if mode == "existing mismatch" {
				l.tx(func(tx *store.AuthTx) error {
					v, e := tx.InventoryDetail(card.ID)
					if e != nil {
						return e
					}
					_, e = tx.FlagHostKeyMismatch(card.ID, v.EndpointRevision)
					return e
				})
			}
			if mode == "touch fault" {
				if e := l.fault("touch-session"); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "expired before dial" {
				fake.onAllowed = func() { fake.onAllowed = nil; l.clock.Advance(6 * time.Minute) }
			}
			previous := get()
			revoke := func() {
				l.tx(func(tx *store.AuthTx) error { _, e := tx.DeleteSession(digest(session), u.ID); return e })
			}
			fake.runFacts = func(ctx context.Context, before func(context.Context) error) (validate.HostFacts, error) {
				if mode == "mismatch" || mode == "mismatch write fault" || mode == "mismatch audit fault" {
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
					return validate.HostFacts{}, sshx.ErrPinnedKeyMismatch
				}
				if mode == "authentication uncertainty" {
					return validate.HostFacts{}, sshx.ErrAccessRejected
				}
				if mode == "credential" {
					return validate.HostFacts{}, sshx.ErrAccessCredential
				}
				if mode == "limited" {
					return validate.HostFacts{}, sshx.ErrAccessLimited
				}
				if mode == "busy" {
					return validate.HostFacts{}, sshx.ErrHostKeyBusy
				}
				if mode == "peer error" {
					return validate.HostFacts{}, errors.New("private fixture peer error")
				}
				if mode == "no callback" {
					return f, nil
				}
				if mode == "revoked before channel" {
					revoke()
				}
				if e := before(ctx); e != nil {
					return validate.HostFacts{}, e
				}
				if mode == "revoked before commit" {
					revoke()
				}
				if mode == "stale before commit" {
					l.tx(func(tx *store.AuthTx) error {
						v, e := tx.InventoryDetail(card.ID)
						if e != nil {
							return e
						}
						m := v.ServerInput
						m.Description = "synthetic changed"
						_, e = tx.SaveInventoryServer(card.ID, m, v.GroupID, l.now())
						return e
					})
				}
				if mode == "facts write fault" {
					if e := l.fault("facts-observation-write"); e != nil {
						t.Fatal(e)
					}
				}
				if mode == "audit fault" {
					if e := l.fault("audit-write"); e != nil {
						t.Fatal(e)
					}
				}
				if mode == "bad projection" {
					f.OSID = "private peer text"
				}
				return f, nil
			}
			ctx := AuditContext(t.Context(), "server.facts_inspect", "", "192.0.2.1")
			out, e := l.InspectServerFacts(ctx, session, func() (Input, error) {
				in := verificationInput(l, card.ID)
				if mode == "invalid DTO" {
					in.Identity["username"] = []byte(`"bad user"`)
				}
				if mode == "wrong revision" {
					in.Identity["endpoint_revision"] = []byte(`"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`)
				}
				return in, nil
			})
			want := ""
			switch mode {
			case "disabled", "named":
				want = "outbound_denied"
			case "wrong revision", "unpinned", "stale before commit":
				want = "conflict_state"
			case "revoked before channel", "revoked before commit":
				want = "unauthenticated"
			case "no callback", "bad projection":
				want = "facts_check_failed"
			case "mismatch", "existing mismatch":
				want = "host_key_mismatch"
			case "authentication uncertainty":
				want = "auth_failed"
			case "credential":
				want = "credential_invalid"
			case "limited", "busy":
				want = "rate_limited"
			case "peer error":
				want = "hostkey_check_failed"
			case "invalid DTO":
				want = "username_invalid"
			case "expired before dial":
				want = "step_up_required"
			}
			if mode == "success" {
				if e != nil || out.Data.(store.FactsResult).RecordedFacts != f {
					t.Fatal("valid observation refused", e)
				}
				d := get()
				if d.RecordedFacts != f || d.RecordedFactsAt == "" || d.Status != "unknown" || d.EndpointRevision == previous.EndpointRevision {
					t.Fatal("wrong committed observation")
				}
			} else {
				if mode == "audit fault" || mode == "touch fault" || mode == "facts write fault" || mode == "mismatch write fault" || mode == "mismatch audit fault" {
					if MapError(e).Status != 500 {
						t.Fatal("audit failure masked")
					}
				} else {
					wantCode(t, e, want)
				}
				d := get()
				if out.Data != nil || d.RecordedFactsAt != "" || d.RecordedFacts != (store.RecordedFacts{}) {
					t.Fatal("failed observation committed")
				}
			}
			if (mode == "disabled" || mode == "named" || mode == "wrong revision" || mode == "expired before dial" || mode == "unpinned" || mode == "existing mismatch" || mode == "invalid DTO" || mode == "touch fault") && fake.attempts != 0 {
				t.Fatal("denied endpoint reached SSH")
			}
			ev, n, e := l.db.ListAudit(t.Context(), audit.Filter{Action: "server.facts_inspect", Result: "ok"}, store.Page{Limit: 10})
			if e != nil {
				t.Fatal(e)
			}
			if mode == "success" {
				if n != 1 || ev[0].ServerID != card.ID || ev[0].EntityID != card.ID || ev[0].Details != (audit.Details{}) {
					t.Fatal("unbound audit")
				}
			} else if n != 0 {
				t.Fatal("failed write has success audit")
			}
		})
	}
}
