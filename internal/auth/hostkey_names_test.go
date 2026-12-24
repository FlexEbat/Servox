package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"servox/internal/audit"
	"servox/internal/sshx"
	"servox/internal/store"
	"strconv"
	"testing"
	"time"
)

type syntheticDNS func(context.Context, string, string) ([]netip.Addr, error)

func (f syntheticDNS) LookupNetIP(c context.Context, n, h string) ([]netip.Addr, error) {
	return f(c, n, h)
}

func TestHostKeyNamePolicyNeverRetargetsOrResolvesDeniedCard(t *testing.T) {
	l := fixture(t)
	_, session := elevated(l)
	card := hostKeyCard(l, "fixture.example", 12222)
	other := hostKeyCard(l, "other.example", 12222)
	target := netip.MustParseAddrPort("127.0.0.1:12222")
	proof := pinProof('d')
	fake := &syntheticInspection{target: target, run: func() (sshx.HostKey, error) { return proof, nil }}
	l.hostKeys = fake
	names := map[string]netip.AddrPort{"fixture.example:12222": target}
	l.ConfigureHostKeyNames(names)
	names["other.example:12222"] = target // owner policy copied; do not broaden it
	var requested int
	var answers []netip.Addr
	var resolutionErr error
	l.hostNames.resolver = syntheticDNS(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		requested++
		deadline, ok := ctx.Deadline()
		if host != "fixture.example." || network != "ip" || !ok || time.Until(deadline) > 2*time.Second {
			t.Fatal("unexpected DNS question or deadline")
		}
		return answers, resolutionErr
	})
	check := func(id int64) error {
		_, e := l.CheckHostKey(t.Context(), session, func() (Input, error) { return keyInput(l, id), nil })
		return e
	}
	wantCode(t, check(other.ID), "outbound_denied")
	if requested != 0 || fake.calls != 0 {
		t.Fatal("unapproved name resolved")
	}
	l.tx(func(tx *store.AuthTx) error {
		return tx.SetSettingJSON("ssh.deny_cidrs", json.RawMessage(`["127.0.0.0/8"]`))
	})
	wantCode(t, check(card.ID), "outbound_denied")
	if requested != 0 || fake.calls != 0 {
		t.Fatal("denied numeric mapping resolved")
	}
	l.tx(func(tx *store.AuthTx) error { return tx.SetSettingJSON("ssh.deny_cidrs", json.RawMessage(`[]`)) })
	for _, tc := range []struct {
		result []netip.Addr
		err    error
	}{
		{nil, errors.New("private-resolver-canary")}, {nil, nil}, {[]netip.Addr{netip.MustParseAddr("127.0.0.2")}, nil}, {[]netip.Addr{target.Addr(), netip.MustParseAddr("127.0.0.2")}, nil},
		{[]netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1")}, nil},
	} {
		l.hostNames.next = time.Time{}
		answers, resolutionErr = tc.result, tc.err
		wantCode(t, check(card.ID), "unreachable")
		var detail store.InventoryDetail
		l.tx(func(tx *store.AuthTx) error { var e error; detail, e = tx.InventoryDetail(card.ID); return e })
		if detail.Status != "offline" || fake.calls != 0 {
			t.Fatal("changed IP did not fail closed")
		}
	}
	l.hostNames.next = time.Time{}
	answers = []netip.Addr{target.Addr(), target.Addr()}
	resolutionErr = nil
	if e := check(card.ID); e != nil || fake.calls != 1 {
		t.Fatal("expected independently allowed numeric target not inspected", e)
	}
	l.tx(func(tx *store.AuthTx) error {
		d, e := tx.InventoryDetail(card.ID)
		if d.Status != "unknown" {
			t.Fatal("valid signed proof did not clear obsolete DNS observation")
		}
		return e
	})
	wantCode(t, check(card.ID), "rate_limited")
}
func TestHostKeyNameRechecksAuthorizationAfterResolver(t *testing.T) {
	for _, mode := range []string{"revoked", "new deny"} {
		t.Run(mode, func(t *testing.T) {
			l := fixture(t)
			user, session := elevated(l)
			card := hostKeyCard(l, "fixture.example", 12222)
			target := netip.MustParseAddrPort("127.0.0.1:12222")
			fake := &syntheticInspection{target: target, run: func() (sshx.HostKey, error) {
				t.Fatal("policy change reached synthetic SSH")
				return sshx.HostKey{}, nil
			}}
			l.hostKeys = fake
			l.ConfigureHostKeyNames(map[string]netip.AddrPort{"fixture.example:12222": target})
			l.hostNames.resolver = syntheticDNS(func(context.Context, string, string) ([]netip.Addr, error) {
				l.tx(func(tx *store.AuthTx) error {
					if mode == "revoked" {
						_, e := tx.DeleteSession(digest(session), user.ID)
						return e
					}
					return tx.SetSettingJSON("ssh.deny_cidrs", json.RawMessage(`["127.0.0.0/8"]`))
				})
				return []netip.Addr{target.Addr()}, nil
			})
			_, e := l.CheckHostKey(t.Context(), session, func() (Input, error) { return keyInput(l, card.ID), nil })
			if mode == "revoked" {
				wantCode(t, e, "unauthenticated")
			} else {
				wantCode(t, e, "outbound_denied")
			}
		})
	}
}

func TestHostKeyDNSObservationAndAuditAtomic(t *testing.T) {
	t.Run("BUG-48: DNS observation and terminal audit commit together", func(t *testing.T) {
		for _, fail := range []bool{false, true} {
			t.Run(strconv.FormatBool(fail), func(t *testing.T) {
				l := fixture(t)
				_, session := elevated(l)
				card := hostKeyCard(l, "fixture.example", 12222)
				target := netip.MustParseAddrPort("127.0.0.1:12222")
				fake := &syntheticInspection{target: target, run: func() (sshx.HostKey, error) { t.Fatal("DNS failure reached SSH"); return sshx.HostKey{}, nil }}
				l.hostKeys = fake
				l.ConfigureHostKeyNames(map[string]netip.AddrPort{"fixture.example:12222": target})
				calls := 0
				l.hostNames.resolver = syntheticDNS(func(context.Context, string, string) ([]netip.Addr, error) {
					calls++
					if fail {
						if e := l.fault("audit-write"); e != nil {
							t.Fatal(e)
						}
					}
					return nil, errors.New("synthetic-resolver-canary")
				})
				ctx := AuditContext(t.Context(), "server.hostkey_check", "", "192.0.2.1")
				_, e := l.CheckHostKey(ctx, session, func() (Input, error) { return keyInput(l, card.ID), nil })
				if e == nil {
					t.Fatal("DNS failure accepted")
				}
				wantStatus := "offline"
				wantCode := 502
				wantTerminal := 1
				if fail {
					wantStatus = "unknown"
					wantCode = 500
					wantTerminal = 0
				}
				if MapError(e).Status != wantCode {
					t.Errorf("expected %d, got %d", wantCode, MapError(e).Status)
				}
				l.tx(func(tx *store.AuthTx) error {
					v, e := tx.InventoryDetail(card.ID)
					if v.Status != wantStatus {
						t.Errorf("state %s expected %s", v.Status, wantStatus)
					}
					return e
				})
				_, committed, e := l.db.ListAudit(t.Context(), audit.Filter{Action: "server.hostkey_check"}, store.Page{Limit: 10})
				if e != nil || committed != wantTerminal {
					t.Fatalf("terminal events before middleware %d, expected %d", committed, wantTerminal)
				}
				// Same call that the HTTP middleware makes after an unsuccessful handler.
				if e = l.FailedAudit(ctx, wantCode); (e != nil) != fail {
					t.Errorf("unexpected terminal audit result: %v", e)
				}
				intents, n, e := l.db.ListAudit(t.Context(), audit.Filter{Action: "server.hostkey_check_started"}, store.Page{Limit: 10})
				if e != nil || n != 1 || intents[0].ServerID != card.ID {
					t.Fatal("committed intent lost")
				}
				results, n, e := l.db.ListAudit(t.Context(), audit.Filter{Action: "server.hostkey_check"}, store.Page{Limit: 10})
				if e != nil || n != wantTerminal {
					t.Fatalf("terminal events %d, expected %d", n, wantTerminal)
				}
				if !fail && (results[0].ServerID != card.ID || results[0].Details.Status != 502 || results[0].Result != "error") {
					t.Fatal("terminal DNS result not linked")
				}
				if calls != 1 || fake.calls != 0 {
					t.Fatal("operation repeated")
				}
			})
		}
	})
}
