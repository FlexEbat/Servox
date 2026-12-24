package auth

import (
	"context"
	"encoding/json"
	"net/netip"
	"servox/internal/audit"
	"servox/internal/sshx"
	"servox/internal/store"
	"servox/internal/validate"
	"testing"
	"time"
)

type scriptedKeyList struct {
	target netip.AddrPort
	calls  int
	run    func(context.Context, string, func(context.Context) error) ([]sshx.HostKey, error)
}

func (p *scriptedKeyList) Allowed(target netip.AddrPort) bool { return target == p.target }
func (p *scriptedKeyList) InspectKeys(ctx context.Context, target netip.AddrPort, kind string, before func(context.Context) error) ([]sshx.HostKey, error) {
	if target != p.target {
		panic("unexpected endpoint")
	}
	p.calls++
	return p.run(ctx, kind, before)
}

func TestHostKeyListRetainsNonpreferredPinAndSingleMismatchEvent(t *testing.T) {
	t.Run("BUG-50: compare exact pin against entire signed observation", func(t *testing.T) {
		l := fixture(t)
		_, session := elevated(l)
		card := hostKeyCard(l, "127.0.0.1", 12222)
		ec, ed, newEC := pinProof('c'), pinProof('e'), pinProof('n')
		ec.KeyType = "ecdsa-sha2-nistp384"
		newEC.KeyType = ec.KeyType
		l.tx(func(tx *store.AuthTx) error {
			v, e := tx.InventoryDetail(card.ID)
			if e != nil {
				return e
			}
			return tx.AcceptHostKeyPin(card.ID, v.EndpointRevision, store.HostKeyPin{}, store.HostKeyPin{Fingerprint: ec.Fingerprint, KeyType: ec.KeyType}, l.now())
		})
		proofs := []sshx.HostKey{ed, ec}
		var failure error
		p := &scriptedKeyList{target: netip.MustParseAddrPort("127.0.0.1:12222"), run: func(ctx context.Context, kind string, before func(context.Context) error) ([]sshx.HostKey, error) {
			if e := before(ctx); e != nil {
				return nil, e
			}
			if kind != "" {
				if kind != ec.KeyType {
					t.Fatal("nonpreferred type lost")
				}
				return []sshx.HostKey{newEC}, failure
			}
			return proofs, failure
		}}
		l.hostKeys = p
		scan := func() (Result, error) {
			ctx := AuditContext(t.Context(), "server.hostkey_check", "", "")
			return l.CheckHostKey(ctx, session, func() (Input, error) { return keyInput(l, card.ID), nil })
		}
		result, e := scan()
		if e != nil {
			t.Fatal(e)
		}
		data := result.Data.(hostKeyList)
		if len(data.Keys) != 2 || data.HostKey != ed || data.Keys[1] != ec {
			t.Fatal("wrong proof list")
		}
		assertTrustUnchanged(l, card, ec, "unknown")
		proofs = []sshx.HostKey{ed}
		failure = sshx.ErrHostKeyCheck
		if got, e := scan(); e == nil || got.Data != nil {
			t.Fatal("partial proof accepted")
		}
		assertTrustUnchanged(l, card, ec, "unknown")
		failure = nil
		// A different type alone in a complete list establishes the missing pin.
		for range 2 {
			if _, e = scan(); e != nil {
				t.Fatal(e)
			}
			assertTrustUnchanged(l, card, ec, "host_key_mismatch")
		}
		events, n, e := l.db.ListAudit(t.Context(), audit.Filter{Action: "server.host_key_changed"}, store.Page{Limit: 10})
		if e != nil || n != 1 || events[0].ServerID != card.ID {
			t.Fatal("mismatch event duplicated or missing")
		}
		proofs = []sshx.HostKey{ed, ec}
		if _, e = scan(); e != nil {
			t.Fatal(e)
		}
		assertTrustUnchanged(l, card, ec, "unknown")
		// The chosen nonpreferred type, not the top-level preferred type, is freshly proved.
		ctx := AuditContext(t.Context(), "server.hostkey_accept", "", "")
		got, e := l.AcceptHostKey(ctx, session, func() (Input, error) { return pinInput(l, card.ID, ec, newEC), nil })
		if e != nil || got.Data != (pinResult{Old: ec, New: newEC}) {
			t.Fatal("exact chosen pin rejected", e)
		}
		assertTrustUnchanged(l, card, newEC, "unknown")
	})
}

func TestHostKeyListReauthorizesAndResolvesEveryProbe(t *testing.T) {
	t.Run("BUG-51: abort before second dial on changed policy or DNS", func(t *testing.T) {
		for _, mode := range []string{"changed DNS", "deny", "revoked", "revision", "success"} {
			t.Run(mode, func(t *testing.T) {
				l := fixture(t)
				u, session := elevated(l)
				card := hostKeyCard(l, "fixture.example", 12222)
				target := netip.MustParseAddrPort("127.0.0.1:12222")
				l.ConfigureHostKeyNames(map[string]netip.AddrPort{"fixture.example:12222": target})
				lookups, dials := 0, 0
				l.hostNames.resolver = syntheticDNS(func(ctx context.Context, network, name string) ([]netip.Addr, error) {
					lookups++
					if name != "fixture.example." || network != "ip" {
						t.Fatal("unapproved lookup")
					}
					deadline, ok := ctx.Deadline()
					if !ok || time.Until(deadline) > 2*time.Second {
						t.Fatal("unbounded DNS")
					}
					if mode == "changed DNS" && lookups == 2 {
						return []netip.Addr{netip.MustParseAddr("127.0.0.2")}, nil
					}
					return []netip.Addr{target.Addr()}, nil
				})
				fake := &scriptedKeyList{target: target, run: func(ctx context.Context, kind string, before func(context.Context) error) ([]sshx.HostKey, error) {
					if kind != "" {
						t.Fatal("not a list")
					}
					var list []sshx.HostKey
					for n, keyType := range []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"} {
						if e := before(ctx); e != nil {
							return nil, e
						}
						dials++
						key := pinProof(byte('a' + n))
						key.KeyType = keyType
						list = append(list, key)
						if n == 0 {
							l.tx(func(tx *store.AuthTx) error {
								switch mode {
								case "deny":
									return tx.SetSettingJSON("ssh.deny_cidrs", json.RawMessage(`["127.0.0.0/8"]`))
								case "revoked":
									_, e := tx.DeleteSession(digest(session), u.ID)
									return e
								case "revision":
									_, e := tx.SaveInventoryServer(card.ID, validate.ServerInput{Name: "changed", Host: "fixture.example", Port: 12222}, nil, l.now())
									return e
								}
								return nil
							})
						}
					}
					return list, nil
				}}
				l.hostKeys = fake
				ctx := AuditContext(t.Context(), "server.hostkey_check", "", "")
				result, e := l.CheckHostKey(ctx, session, func() (Input, error) { return keyInput(l, card.ID), nil })
				if mode == "success" {
					if e != nil || len(result.Data.(hostKeyList).Keys) != 5 || dials != 5 || lookups != 5 {
						t.Fatal("one explicit action did not finish", e)
					}
					_, e = l.CheckHostKey(t.Context(), session, func() (Input, error) { return keyInput(l, card.ID), nil })
					wantCode(t, e, "rate_limited")
					if lookups != 5 || dials != 5 {
						t.Fatal("cooldown allowed further contact")
					}
					return
				}
				want := map[string]string{"changed DNS": "unreachable", "deny": "outbound_denied", "revoked": "unauthenticated", "revision": "conflict_state"}[mode]
				wantCode(t, e, want)
				if result.Data != nil || dials != 1 {
					t.Fatal("continued after authorization/endpoint changed")
				}
				expectedLookups := 1
				if mode == "changed DNS" {
					expectedLookups = 2
				}
				if lookups != expectedLookups {
					t.Fatal("resolver used after denied policy")
				}
				if mode == "changed DNS" {
					if e = l.FailedAudit(ctx, 502); e != nil {
						t.Fatal(e)
					}
					items, n, e := l.db.ListAudit(t.Context(), audit.Filter{Action: "server.hostkey_check"}, store.Page{Limit: 10})
					if e != nil || n != 1 || items[0].ServerID != card.ID || items[0].Details.Status != 502 {
						t.Fatal("DNS outcome lost or duplicated")
					}
					assertTrustUnchanged(l, card, sshx.HostKey{}, "offline")
				}
			})
		}
	})
}

func TestHostKeySelectedAbsentAndUnrelatedFailedReplacement(t *testing.T) {
	l := fixture(t)
	_, session := elevated(l)
	card, old := pinnedTrustFixture(l, "127.0.0.1")
	next := pinProof('n')
	next.KeyType = "ecdsa-sha2-nistp256"
	fake := &scriptedKeyList{target: netip.MustParseAddrPort("127.0.0.1:12222")}
	l.hostKeys = fake
	for _, mode := range []string{"absent", "wrong digest", "empty success", "wrong type"} {
		fake.run = func(ctx context.Context, kind string, before func(context.Context) error) ([]sshx.HostKey, error) {
			if kind != next.KeyType {
				t.Fatal("wrong selected type")
			}
			if e := before(ctx); e != nil {
				return nil, e
			}
			switch mode {
			case "absent":
				return nil, sshx.ErrHostKeyAbsent
			case "empty success":
				return nil, nil
			case "wrong type":
				return []sshx.HostKey{old}, nil
			default:
				wrong := next
				wrong.Fingerprint = pinProof('w').Fingerprint
				return []sshx.HostKey{wrong}, nil
			}
		}
		ctx := AuditContext(t.Context(), "server.hostkey_accept", "", "")
		got, e := l.AcceptHostKey(ctx, session, func() (Input, error) { return pinInput(l, card.ID, old, next), nil })
		code := "host_key_mismatch"
		if mode == "empty success" || mode == "wrong type" {
			code = "hostkey_check_failed"
		}
		wantCode(t, e, code)
		if got.Data != nil {
			t.Fatal("rejected proof leaked")
		}
		assertTrustUnchanged(l, card, old, "unknown")
		if e = l.FailedAudit(ctx, MapError(e).Status); e != nil {
			t.Fatal(e)
		}
	}
	_, n, e := l.db.ListAudit(t.Context(), audit.Filter{Action: "server.host_key_changed"}, store.Page{Limit: 10})
	if e != nil || n != 0 {
		t.Fatal("unrelated type change falsely flags pin")
	}
	_, n, e = l.db.ListAudit(t.Context(), audit.Filter{Action: "server.hostkey_accept"}, store.Page{Limit: 10})
	if e != nil || n != 4 {
		t.Fatal("terminal audit missing/duplicated")
	}
}

func TestHostKeySelectedAbsenceRechecksRevokedSession(t *testing.T) {
	l := fixture(t)
	u, session := elevated(l)
	card, old := pinnedTrustFixture(l, "127.0.0.1")
	p := &scriptedKeyList{target: netip.MustParseAddrPort("127.0.0.1:12222"), run: func(ctx context.Context, _ string, before func(context.Context) error) ([]sshx.HostKey, error) {
		if e := before(ctx); e != nil {
			return nil, e
		}
		l.tx(func(tx *store.AuthTx) error { _, e := tx.DeleteSession(digest(session), u.ID); return e })
		return nil, sshx.ErrHostKeyAbsent
	}}
	l.hostKeys = p
	got, e := l.AcceptHostKey(t.Context(), session, func() (Input, error) { return pinInput(l, card.ID, old, pinProof('n')), nil })
	wantCode(t, e, "unauthenticated")
	if got.Data != nil {
		t.Fatal("revoked session got proof")
	}
	assertTrustUnchanged(l, card, old, "unknown")
}
