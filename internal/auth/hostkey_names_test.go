package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"servox/internal/sshx"
	"servox/internal/store"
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
