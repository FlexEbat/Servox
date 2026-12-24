package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"servox/internal/sshx"
	"servox/internal/store"
	"testing"
)

func pinnedTrustFixture(l *lab, host string) (store.InventoryServer, sshx.HostKey) {
	l.t.Helper()
	card := hostKeyCard(l, host, 12222)
	pin := pinProof('o')
	l.tx(func(tx *store.AuthTx) error {
		v, e := tx.InventoryDetail(card.ID)
		if e != nil {
			return e
		}
		return tx.AcceptHostKeyPin(card.ID, v.EndpointRevision, store.HostKeyPin{}, store.HostKeyPin{Fingerprint: pin.Fingerprint, KeyType: pin.KeyType}, l.now())
	})
	return card, pin
}
func assertTrustUnchanged(l *lab, card store.InventoryServer, pin sshx.HostKey, status string) {
	l.t.Helper()
	l.tx(func(tx *store.AuthTx) error {
		v, e := tx.InventoryDetail(card.ID)
		if e != nil {
			return e
		}
		if v.Status != status || v.HostKey.Fingerprint != pin.Fingerprint || v.HostKey.KeyType != pin.KeyType {
			l.t.Fatal("failed operation changed trusted record")
		}
		return nil
	})
}

func TestHostKeyTrustInputAndPrecontactFailures(t *testing.T) {
	l := fixture(t)
	_, session := elevated(l)
	card, old := pinnedTrustFixture(l, "127.0.0.1")
	next := pinProof('n')
	for _, tc := range []struct {
		edit func(*Input)
		code string
	}{
		{func(i *Input) { i.ID = "0" }, "not_found"},
		{func(i *Input) { i.Identity["fingerprint"] = json.RawMessage(`false`) }, "invalid_json"},
		{func(i *Input) { i.Identity["endpoint_revision"] = json.RawMessage(`"bad"`) }, "invalid_json"},
		{func(i *Input) { i.Identity["previous_fingerprint"] = json.RawMessage(`"bad"`) }, "fingerprint_invalid"},
		{func(i *Input) { i.Identity["previous_key_type"] = json.RawMessage(`"bad"`) }, "key_type_invalid"},
	} {
		in := pinInput(l, card.ID, old, next)
		tc.edit(&in)
		_, e := readPinSelection(in)
		wantCode(t, e, tc.code)
	}
	fake := &syntheticInspection{target: netip.MustParseAddrPort("127.0.0.1:12222"), run: func() (sshx.HostKey, error) { t.Fatal("precontact refusal reached peer"); return sshx.HostKey{}, nil }}
	l.hostKeys = fake
	_, e := l.AcceptHostKey(t.Context(), session, func() (Input, error) { return pinInput(l, card.ID, pinProof('x'), next), nil })
	wantCode(t, e, "conflict_state")
	_, e = l.AcceptHostKey(t.Context(), session, func() (Input, error) { return Input{}, deny(400, "invalid_json") })
	wantCode(t, e, "invalid_json")
	_, e = l.VerifyServerAccess(t.Context(), session, func() (Input, error) { return verificationInput(l, card.ID), nil })
	wantCode(t, e, "outbound_denied")
	assertTrustUnchanged(l, card, old, "unknown")
}
func TestHostKeyTrustSessionWriteFailure(t *testing.T) {
	for _, op := range []string{"pin", "access"} {
		t.Run(op, func(t *testing.T) {
			l := fixture(t)
			_, session := elevated(l)
			card, pin := pinnedTrustFixture(l, "127.0.0.1")
			fake := &syntheticAccess{syntheticInspection: syntheticInspection{target: netip.MustParseAddrPort("127.0.0.1:12222"), run: func() (sshx.HostKey, error) {
				t.Fatal("session write failure reached peer")
				return sshx.HostKey{}, nil
			}}, verify: func(sshx.HostKey, sshx.AccessCredentials) error {
				t.Fatal("session write failure reached verifier")
				return nil
			}}
			l.hostKeys = fake
			if e := l.fault("touch-session"); e != nil {
				t.Fatal(e)
			}
			var e error
			if op == "pin" {
				_, e = l.AcceptHostKey(t.Context(), session, func() (Input, error) { return pinInput(l, card.ID, pin, pinProof('n')), nil })
			} else {
				_, e = l.VerifyServerAccess(t.Context(), session, func() (Input, error) { return verificationInput(l, card.ID), nil })
			}
			if e == nil || MapError(e).Status != 500 {
				t.Fatal("session write failure ignored")
			}
			assertTrustUnchanged(l, card, pin, "unknown")
		})
	}
}
func TestHostKeyTrustTerminalStoreFailures(t *testing.T) {
	for _, mode := range []string{"inspect state", "inspect audit", "pin state", "pin audit", "pin publish", "access mismatch state", "access mismatch audit", "access clear state"} {
		t.Run(mode, func(t *testing.T) {
			l := fixture(t)
			_, session := elevated(l)
			card, pin := pinnedTrustFixture(l, "127.0.0.1")
			next, other := pinProof('n'), pinProof('x')
			status := "unknown"
			if mode == "access clear state" {
				l.tx(func(tx *store.AuthTx) error {
					v, e := tx.InventoryDetail(card.ID)
					if e != nil {
						return e
					}
					_, e = tx.FlagHostKeyMismatch(card.ID, v.EndpointRevision)
					return e
				})
				status = "host_key_mismatch"
			}
			fail := func() {
				kind := "server-state-write"
				if mode == "inspect audit" || mode == "pin audit" || mode == "access mismatch audit" {
					kind = "audit-write"
				}
				if e := l.fault(kind); e != nil {
					t.Fatal(e)
				}
			}
			var fake = &syntheticAccess{syntheticInspection: syntheticInspection{target: netip.MustParseAddrPort("127.0.0.1:12222"), run: func() (sshx.HostKey, error) {
				fail()
				if mode == "pin publish" {
					return next, nil
				}
				return other, nil
			}}, verify: func(sshx.HostKey, sshx.AccessCredentials) error {
				fail()
				if mode == "access clear state" {
					return nil
				}
				return sshx.ErrPinnedKeyMismatch
			}}
			l.hostKeys = fake
			var e error
			switch mode {
			case "inspect state", "inspect audit":
				_, e = l.CheckHostKey(AuditContext(t.Context(), "server.hostkey_check", "", ""), session, func() (Input, error) { return keyInput(l, card.ID), nil })
			case "pin state", "pin audit", "pin publish":
				_, e = l.AcceptHostKey(AuditContext(t.Context(), "server.hostkey_accept", "", ""), session, func() (Input, error) { return pinInput(l, card.ID, pin, next), nil })
			default:
				_, e = l.VerifyServerAccess(AuditContext(t.Context(), "server.access_verify", "", ""), session, func() (Input, error) { return verificationInput(l, card.ID), nil })
			}
			if e == nil || MapError(e).Status != 500 {
				t.Fatal("storage failure ignored", e)
			}
			assertTrustUnchanged(l, card, pin, status)
		})
	}
}
func TestHostKeyTrustPostProofAndResolverFailures(t *testing.T) {
	for _, mode := range []string{"pin changed policy", "pin failed proof", "access changed policy", "pin DNS", "access DNS", "DNS write"} {
		t.Run(mode, func(t *testing.T) {
			l := fixture(t)
			_, session := elevated(l)
			host := "127.0.0.1"
			if mode == "pin DNS" || mode == "access DNS" || mode == "DNS write" {
				host = "fixture.example"
			}
			card, pin := pinnedTrustFixture(l, host)
			next := pinProof('n')
			target := netip.MustParseAddrPort("127.0.0.1:12222")
			changed := func() {
				l.tx(func(tx *store.AuthTx) error {
					return tx.SetSettingJSON("ssh.deny_cidrs", json.RawMessage(`["127.0.0.0/8"]`))
				})
			}
			fake := &syntheticAccess{syntheticInspection: syntheticInspection{target: target, run: func() (sshx.HostKey, error) {
				if mode == "pin failed proof" {
					return sshx.HostKey{}, sshx.ErrHostKeyBusy
				}
				if mode != "pin changed policy" {
					t.Fatal("unapproved DNS reached peer")
				}
				changed()
				return next, nil
			}}, verify: func(sshx.HostKey, sshx.AccessCredentials) error {
				if mode != "access changed policy" {
					t.Fatal("unapproved DNS reached verifier")
				}
				changed()
				return nil
			}}
			l.hostKeys = fake
			if host == "fixture.example" {
				l.ConfigureHostKeyNames(map[string]netip.AddrPort{"fixture.example:12222": target})
				l.hostNames.resolver = syntheticDNS(func(context.Context, string, string) ([]netip.Addr, error) {
					if mode == "DNS write" {
						if e := l.fault("server-state-write"); e != nil {
							t.Fatal(e)
						}
					}
					return nil, errors.New("synthetic dns failure")
				})
			}
			var e error
			switch mode {
			case "access DNS", "access changed policy":
				_, e = l.VerifyServerAccess(t.Context(), session, func() (Input, error) { return verificationInput(l, card.ID), nil })
			case "DNS write":
				_, e = l.CheckHostKey(t.Context(), session, func() (Input, error) { return keyInput(l, card.ID), nil })
			default:
				_, e = l.AcceptHostKey(t.Context(), session, func() (Input, error) { return pinInput(l, card.ID, pin, next), nil })
			}
			switch mode {
			case "pin failed proof":
				wantCode(t, e, "rate_limited")
			case "pin DNS", "access DNS":
				wantCode(t, e, "unreachable")
				assertTrustUnchanged(l, card, pin, "offline")
				return
			case "DNS write":
				if e == nil || MapError(e).Status != 500 {
					t.Fatal("DNS persistence failure ignored")
				}
			default:
				wantCode(t, e, "outbound_denied")
			}
			assertTrustUnchanged(l, card, pin, "unknown")
		})
	}
}
func TestHostKeyResolverDefensiveMembership(t *testing.T) {
	l := fixture(t)
	target := inspectionEndpoint{Address: netip.MustParseAddrPort("127.0.0.1:12222"), Name: "fixture.example"}
	wantCode(t, l.resolveForInspection(t.Context(), "", "servers.hostkey", 1, "", target), "outbound_denied")
	l.hostNames.resolver = syntheticDNS(func(context.Context, string, string) ([]netip.Addr, error) {
		t.Fatal("busy resolver invoked")
		return nil, nil
	})
	l.hostNames.mu.Lock()
	defer l.hostNames.mu.Unlock()
	wantCode(t, l.resolveForInspection(t.Context(), "", "servers.hostkey", 1, "", target), "rate_limited")
}
