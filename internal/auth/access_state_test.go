package auth

import (
	"errors"
	"net/netip"
	"servox/internal/audit"
	"servox/internal/sshx"
	"servox/internal/store"
	"testing"
	"time"
)

func TestVerifiedAccessDurableUnconfirmedObservation(t *testing.T) {
	l := fixture(t)
	_, session := elevated(l)
	card := hostKeyCard(l, "127.0.0.1", 12222)
	pin := pinProof('u')
	fake := &syntheticAccess{syntheticInspection: syntheticInspection{target: netip.MustParseAddrPort("127.0.0.1:12222"), run: func() (sshx.HostKey, error) { return pin, nil }}}
	l.hostKeys = fake
	if _, e := l.AcceptHostKey(t.Context(), session, func() (Input, error) { return pinInput(l, card.ID, sshx.HostKey{}, pin), nil }); e != nil {
		t.Fatal(e)
	}
	ctx := AuditContext(t.Context(), "server.access_verify", "", "192.0.2.1")
	check := func(status, state string, at time.Time) {
		t.Helper()
		l.tx(func(tx *store.AuthTx) error {
			row, e := tx.InventoryDetail(card.ID)
			wantAt := ""
			if state != "" {
				wantAt = stampTime(at)
			}
			if e == nil && (row.Status != status || !row.InventoryOnly || row.LastAccessCheck != (store.AccessObservation{State: state, At: wantAt})) {
				t.Fatalf("unexpected local observation: status=%q state=%+v", row.Status, row.LastAccessCheck)
			}
			return e
		})
	}
	attempt := func(err error, code string) {
		t.Helper()
		fake.verify = func(sshx.HostKey, sshx.AccessCredentials) error { return err }
		got, e := l.VerifyServerAccess(ctx, session, func() (Input, error) { return verificationInput(l, card.ID), nil })
		if code == "" {
			if e != nil || got.Data.(map[string]bool)["verified"] != true {
				t.Fatal("explicit verification failed", e)
			}
		} else {
			wantCode(t, e, code)
		}
	}
	check("unknown", "", time.Time{})
	attempt(sshx.ErrAccessRejected, "auth_failed")
	first := l.now()
	check("unknown", "unconfirmed", first)
	l.clock.Advance(time.Second)
	attempt(sshx.ErrAccessLimited, "rate_limited")
	attempt(errors.New("synthetic transport"), "hostkey_check_failed")
	check("unknown", "unconfirmed", first)
	for range 2 {
		l.clock.Advance(time.Second)
		attempt(sshx.ErrAccessRejected, "auth_failed")
	}
	last := l.now()
	check("unknown", "unconfirmed", last)
	// Reopening the same temporary database does not lose the observation.
	l.reopen(l.key, false)
	l.hostKeys = fake
	check("unknown", "unconfirmed", last)
	attempt(sshx.ErrPinnedKeyMismatch, "host_key_mismatch")
	check("host_key_mismatch", "unconfirmed", last)
	if _, e := l.CheckHostKey(ctx, session, func() (Input, error) { return keyInput(l, card.ID), nil }); e != nil {
		t.Fatal(e)
	}
	check("unknown", "unconfirmed", last)
	l.clock.Advance(time.Second)
	attempt(nil, "")
	acceptedAt := l.now()
	check("unknown", "verified", acceptedAt)
	l.clock.Advance(time.Second)

	// Reject the terminal audit only after the explicit attempt started.
	fake.verify = func(sshx.HostKey, sshx.AccessCredentials) error {
		if e := l.fault("audit-write"); e != nil {
			t.Fatal(e)
		}
		return sshx.ErrAccessRejected
	}
	_, e := l.VerifyServerAccess(ctx, session, func() (Input, error) { return verificationInput(l, card.ID), nil })
	if MapError(e).Status != 500 {
		t.Fatal("terminal audit failure was masked", e)
	}
	check("unknown", "verified", acceptedAt)
}

func TestVerifiedAccessRejectionAuditLinked(t *testing.T) {
	l := fixture(t)
	_, session := elevated(l)
	card, _ := pinnedTrustFixture(l, "127.0.0.1")
	l.hostKeys = &syntheticAccess{syntheticInspection: syntheticInspection{target: netip.MustParseAddrPort("127.0.0.1:12222")}, verify: func(sshx.HostKey, sshx.AccessCredentials) error { return sshx.ErrAccessRejected }}
	ctx := AuditContext(t.Context(), "server.access_verify", "", "192.0.2.1")
	_, e := l.VerifyServerAccess(ctx, session, func() (Input, error) { return verificationInput(l, card.ID), nil })
	wantCode(t, e, "auth_failed")
	rows, n, e := l.db.ListAudit(t.Context(), audit.Filter{Action: "server.access_verify"}, store.Page{Limit: 10})
	if e != nil || n != 1 || rows[0].Result != "error" || rows[0].ServerID != card.ID {
		t.Fatal("refusal was not committed as a single bound terminal audit", n, e)
	}
}

func TestVerifiedAccessObservationStorageFailure(t *testing.T) {
	l := fixture(t)
	_, session := elevated(l)
	card, _ := pinnedTrustFixture(l, "127.0.0.1")
	l.hostKeys = &syntheticAccess{syntheticInspection: syntheticInspection{target: netip.MustParseAddrPort("127.0.0.1:12222")}, verify: func(sshx.HostKey, sshx.AccessCredentials) error {
		if e := l.fault("access-observation-write"); e != nil {
			t.Fatal(e)
		}
		return sshx.ErrAccessRejected
	}}
	ctx := AuditContext(t.Context(), "server.access_verify", "", "192.0.2.1")
	_, e := l.VerifyServerAccess(ctx, session, func() (Input, error) { return verificationInput(l, card.ID), nil })
	if MapError(e).Status != 500 {
		t.Fatal("storage failure hidden", e)
	}
	l.tx(func(tx *store.AuthTx) error {
		got, e := tx.InventoryDetail(card.ID)
		if e == nil && (got.Status != "unknown" || got.LastAccessCheck != (store.AccessObservation{})) {
			t.Fatal("failed observation published")
		}
		return e
	})
}
