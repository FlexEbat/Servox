package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"servox/internal/audit"
	"servox/internal/sshx"
	"servox/internal/store"
	"servox/internal/validate"
	"strconv"
	"strings"
	"testing"
	"time"
)

type syntheticInspection struct {
	target netip.AddrPort
	second netip.AddrPort
	calls  int
	run    func() (sshx.HostKey, error)
}

func (s *syntheticInspection) Allowed(p netip.AddrPort) bool { return p == s.target || p == s.second }
func (s *syntheticInspection) InspectKeys(ctx context.Context, p netip.AddrPort, _ string, before func(context.Context) error) ([]sshx.HostKey, error) {
	if e := before(ctx); e != nil {
		return nil, e
	}
	s.calls++
	if p != s.target {
		panic("different endpoint reached fixture")
	}
	key, e := s.run()
	if e != nil {
		return nil, e
	}
	return []sshx.HostKey{key}, nil
}
func hostKeyCard(l *lab, host string, port int) store.InventoryServer {
	l.t.Helper()
	var card store.InventoryServer
	l.tx(func(tx *store.AuthTx) error {
		var e error
		card, e = tx.SaveInventoryServer(0, validate.ServerInput{Name: "fixture-" + host, Host: host, Port: port}, nil, l.now())
		return e
	})
	return card
}
func keyInput(l *lab, id int64) Input {
	l.t.Helper()
	revision := strings.Repeat("a", 64)
	l.tx(func(tx *store.AuthTx) error {
		rec, e := tx.InventoryDetail(id)
		if errors.Is(e, store.ErrInventoryNotFound) {
			return nil
		}
		if e != nil {
			return e
		}
		revision = rec.EndpointRevision
		return nil
	})
	return Input{Identity: map[string]json.RawMessage{"server_id": json.RawMessage(strconv.Quote(strconv.FormatInt(id, 10))), "endpoint_revision": json.RawMessage(strconv.Quote(revision))}}
}
func TestHostKeyAuthorizedSingleSelectionAndAudit(t *testing.T) {
	l := fixture(t)
	_, session := elevated(l)
	card := hostKeyCard(l, "127.0.0.1", 12222)
	result := pinProof('f')
	p := &syntheticInspection{target: netip.MustParseAddrPort("127.0.0.1:12222"), run: func() (sshx.HostKey, error) { return result, nil }}
	l.hostKeys = p
	ctx := AuditContext(t.Context(), "server.hostkey_check", "", "192.0.2.1")
	r, e := l.CheckHostKey(ctx, session, func() (Input, error) { return keyInput(l, card.ID), nil })
	if e != nil || r.Data.(hostKeyList).HostKey != result || p.calls != 1 {
		t.Fatal("host inspection", e, p.calls)
	}
	events, n, e := l.db.ListAudit(ctx, audit.Filter{Action: "server.hostkey_check"}, store.Page{Limit: 10})
	if e != nil || n != 1 || events[0].ServerID != card.ID || events[0].Result != "ok" {
		t.Fatal("missing audit result", n, e)
	}
	start, n, e := l.db.ListAudit(ctx, audit.Filter{Action: "server.hostkey_check_started"}, store.Page{Limit: 10})
	if e != nil || n != 1 || start[0].ServerID != card.ID {
		t.Fatal("missing audit intent", n, e)
	}
	for _, x := range []error{sshx.ErrHostKeyDenied, sshx.ErrHostKeyBusy, errors.New("private fixture peer text")} {
		p.run = func() (sshx.HostKey, error) { return sshx.HostKey{}, x }
		want := "hostkey_check_failed"
		if x == sshx.ErrHostKeyDenied {
			want = "outbound_denied"
		}
		if x == sshx.ErrHostKeyBusy {
			want = "rate_limited"
		}
		_, e = l.CheckHostKey(ctx, session, func() (Input, error) { return keyInput(l, card.ID), nil })
		wantCode(t, e, want)
	}
}
func TestMembershipAndCIDRCheckedBeforeInspection(t *testing.T) {
	l := fixture(t)
	_, session := elevated(l)
	card := hostKeyCard(l, "127.0.0.1", 12222)
	wrongPort := hostKeyCard(l, "127.0.0.2", 12223)
	dns := hostKeyCard(l, "local.invalid", 22)
	p := &syntheticInspection{target: netip.MustParseAddrPort("127.0.0.1:12222"), run: func() (sshx.HostKey, error) { t.Fatal("denied target inspected"); return sshx.HostKey{}, nil }}
	l.hostKeys = p
	for _, req := range []struct {
		input Input
		want  string
	}{{Input{}, "server_id_invalid"}, {Input{Identity: map[string]json.RawMessage{"server_id": json.RawMessage("7")}}, "server_id_invalid"}, {keyInput(l, 99999), "not_found"}, {keyInput(l, wrongPort.ID), "outbound_denied"}, {keyInput(l, dns.ID), "outbound_denied"}} {
		_, e := l.CheckHostKey(t.Context(), session, func() (Input, error) { return req.input, nil })
		wantCode(t, e, req.want)
	}
	for _, mode := range []string{"missing", "wrong type", "invalid hex", "extra"} {
		in := keyInput(l, card.ID)
		switch mode {
		case "missing":
			delete(in.Identity, "endpoint_revision")
		case "wrong type":
			in.Identity["endpoint_revision"] = json.RawMessage("7")
		case "invalid hex":
			in.Identity["endpoint_revision"] = json.RawMessage(strconv.Quote(strings.Repeat("A", 64)))
		case "extra":
			in.Identity["host"] = json.RawMessage(`"127.0.0.1"`)
		}
		_, e := l.CheckHostKey(t.Context(), session, func() (Input, error) { return in, nil })
		wantCode(t, e, "invalid_json")
	}
	for _, raw := range []string{`null`, `"bad"`, `["not-cidr"]`, `["127.0.0.0/8"]`, `["::ffff:127.0.0.0/104"]`} {
		l.tx(func(tx *store.AuthTx) error { return tx.SetSettingJSON("ssh.deny_cidrs", json.RawMessage(raw)) })
		_, e := l.CheckHostKey(t.Context(), session, func() (Input, error) { return keyInput(l, card.ID), nil })
		wantCode(t, e, "outbound_denied")
	}
	l.tx(func(tx *store.AuthTx) error { return tx.SetSettingJSON("ssh.deny_cidrs", json.RawMessage(`[]`)) })
	l.ConfigureHostKeys(nil)
	_, e := l.CheckHostKey(t.Context(), session, func() (Input, error) { return keyInput(l, card.ID), nil })
	wantCode(t, e, "outbound_denied")
	if p.calls != 0 {
		t.Fatal("denied network check")
	}
}
func TestHostKeyRechecksAuthorizationAndSelectedCard(t *testing.T) {
	for _, change := range []string{"step before body", "step during body", "session deleted after proof", "card edited after proof", "card changed to allowed address", "deny after proof", "bad body"} {
		t.Run(change, func(t *testing.T) {
			l := fixture(t)
			u, session := elevated(l)
			card := hostKeyCard(l, "127.0.0.1", 12222)
			p := &syntheticInspection{target: netip.MustParseAddrPort("127.0.0.1:12222")}
			l.hostKeys = p
			if change == "card changed to allowed address" {
				p.second = netip.MustParseAddrPort("127.0.0.2:12222")
			}
			p.run = func() (sshx.HostKey, error) {
				l.tx(func(tx *store.AuthTx) error {
					switch change {
					case "session deleted after proof":
						_, e := tx.DeleteSession(digest(session), u.ID)
						return e
					case "card edited after proof", "card changed to allowed address":
						_, e := tx.SaveInventoryServer(card.ID, validate.ServerInput{Name: card.Name, Host: "127.0.0.2", Port: 12222}, nil, l.now())
						return e
					case "deny after proof":
						return tx.SetSettingJSON("ssh.deny_cidrs", json.RawMessage(`["127.0.0.0/8"]`))
					default:
						t.Fatal("inspection must not run")
						return nil
					}
				})
				return pinProof('f'), nil
			}
			if change == "step before body" {
				l.clock.Advance(10 * time.Minute)
			}
			ctx := AuditContext(t.Context(), "server.hostkey_check", "", "192.0.2.1")
			r, e := l.CheckHostKey(ctx, session, func() (Input, error) {
				if change == "step before body" {
					t.Fatal("unauthorized body consumed")
				}
				if change == "step during body" {
					l.clock.Advance(10 * time.Minute)
				}
				if change == "bad body" {
					return Input{}, deny(400, "invalid_json")
				}
				return keyInput(l, card.ID), nil
			})
			want := map[string]string{"step before body": "step_up_required", "step during body": "step_up_required", "session deleted after proof": "unauthenticated", "card edited after proof": "conflict_state", "card changed to allowed address": "conflict_state", "deny after proof": "outbound_denied", "bad body": "invalid_json"}[change]
			wantCode(t, e, want)
			if r.Data != nil {
				t.Fatal("proof leaked after revoked access")
			}
			if e = l.FailedAudit(ctx, MapError(e).Status); e != nil {
				t.Fatal(e)
			}
			items, n, e := l.db.ListAudit(t.Context(), audit.Filter{Action: "server.hostkey_check"}, store.Page{Limit: 10})
			wantID := int64(0)
			if p.calls == 1 {
				wantID = card.ID
			}
			if e != nil || n != 1 || items[0].ServerID != wantID || items[0].EntityID != wantID {
				t.Fatal("terminal audit target after authorization change", n, e)
			}

		})
	}
}

func TestHostKeyStorageFailureBeforeContact(t *testing.T) {
	for _, fault := range []string{"touch-session", "audit-write", "read-hostkey-denies"} {
		t.Run(fault, func(t *testing.T) {
			l := fixture(t)
			_, session := elevated(l)
			card := hostKeyCard(l, "127.0.0.1", 12222)
			p := &syntheticInspection{target: netip.MustParseAddrPort("127.0.0.1:12222"), run: func() (sshx.HostKey, error) { t.Fatal("storage failure allowed network"); return sshx.HostKey{}, nil }}
			l.hostKeys = p
			in := keyInput(l, card.ID)
			revision, _ := field(in.Identity, "endpoint_revision", "")
			if e := l.fault(fault); e != nil {
				t.Fatal(e)
			}
			if fault == "read-hostkey-denies" {
				l.tx(func(tx *store.AuthTx) error {
					_, _, e := l.inspectionTarget(tx, card.ID, revision, nil)
					if e == nil {
						t.Error("policy read failure allowed network")
					}
					return nil
				})
			} else {
				ctx := AuditContext(t.Context(), "server.hostkey_check", "", "192.0.2.1")
				out, e := l.CheckHostKey(ctx, session, func() (Input, error) { return keyInput(l, card.ID), nil })
				if e == nil || out.Data != nil || p.calls != 0 {
					t.Fatal("storage failure allowed network")
				}
			}
		})
	}
}

func TestHostKeyRevisionBindsExplicitEndpointAndAudit(t *testing.T) {
	t.Run("BUG-45: stale displayed endpoint cannot cause a different dial", func(t *testing.T) {
		l := fixture(t)
		_, session := elevated(l)
		card := hostKeyCard(l, "127.0.0.1", 12222)
		stale := keyInput(l, card.ID)
		l.tx(func(tx *store.AuthTx) error {
			_, e := tx.SaveInventoryServer(card.ID, validate.ServerInput{Name: card.Name, Host: "127.0.0.2", Port: 12223}, nil, l.now())
			return e
		})
		target := netip.MustParseAddrPort("127.0.0.2:12223")
		p := &syntheticInspection{target: target, second: netip.MustParseAddrPort("127.0.0.1:12222"), run: func() (sshx.HostKey, error) {
			return pinProof('f'), nil
		}}
		l.hostKeys = p
		ctx := AuditContext(t.Context(), "server.hostkey_check", "", "192.0.2.1")
		r, e := l.CheckHostKey(ctx, session, func() (Input, error) { return stale, nil })
		wantCode(t, e, "conflict_state")
		if r.Data != nil || p.calls != 0 {
			t.Fatal("stale revision caused a connection")
		}
		if e = l.FailedAudit(ctx, MapError(e).Status); e != nil {
			t.Fatal(e)
		}
		events, n, e := l.db.ListAudit(t.Context(), audit.Filter{Action: "server.hostkey_check"}, store.Page{Limit: 10})
		if e != nil || n != 1 || events[0].ServerID != card.ID || events[0].EntityID != card.ID {
			t.Fatal("stale known target was not audited", n, e)
		}
		ctx = AuditContext(t.Context(), "server.hostkey_check", "", "192.0.2.1")
		fresh := keyInput(l, card.ID)
		r, e = l.CheckHostKey(ctx, session, func() (Input, error) { return fresh, nil })
		if e != nil || r.Data == nil || p.calls != 1 {
			t.Fatal("fresh manual inspection failed", e)
		}

	})
}

func TestHostKeyCanceledIntentGetsBoundedTerminalAudit(t *testing.T) {
	t.Run("BUG-44: committed intent retains a terminal audit on cancellation", func(t *testing.T) {
		l := fixture(t)
		_, session := elevated(l)
		card := hostKeyCard(l, "127.0.0.1", 12222)
		in := keyInput(l, card.ID)
		ctx, cancel := context.WithCancel(AuditContext(t.Context(), "server.hostkey_check", "", "192.0.2.1"))
		defer cancel()
		p := &syntheticInspection{target: netip.MustParseAddrPort("127.0.0.1:12222"), run: func() (sshx.HostKey, error) { cancel(); return sshx.HostKey{}, sshx.ErrHostKeyCheck }}
		l.hostKeys = p
		r, e := l.CheckHostKey(ctx, session, func() (Input, error) { return in, nil })
		if e == nil || r.Data != nil || p.calls != 1 || ctx.Err() != context.Canceled {
			t.Fatal("canceled proof was returned")
		}
		if e = l.FailedAudit(ctx, MapError(e).Status); e != nil {
			t.Fatal("terminal cancellation audit lost", e)
		}
		items, n, e := l.db.ListAudit(t.Context(), audit.Filter{Action: "server.hostkey_check"}, store.Page{Limit: 10})
		if e != nil || n != 1 || items[0].Details.Status != 499 || items[0].ServerID != card.ID || items[0].Result != "error" {
			t.Fatal("incorrect cancellation audit", n, e)
		}
		// Detached terminal audit also distinguishes an expired request deadline.
		ctx = AuditContext(t.Context(), "server.hostkey_check", "", "192.0.2.1")
		markKnownHostKeyTarget(ctx, card.ID, true)
		expired, stop := context.WithDeadline(ctx, time.Unix(1, 0))
		defer stop()
		if e = l.FailedAudit(expired, 500); e != nil {
			t.Fatal("deadline audit lost", e)
		}
		items, n, e = l.db.ListAudit(t.Context(), audit.Filter{Action: "server.hostkey_check"}, store.Page{Limit: 10})
		if e != nil || n != 2 || items[0].Details.Status != 504 || items[0].ServerID != card.ID {
			t.Fatal("incorrect deadline audit", n, e)
		}
		if p.calls != 1 {
			t.Fatal("audit repeated network operation")
		}

	})
}
