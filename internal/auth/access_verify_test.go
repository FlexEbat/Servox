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
	"strings"
	"testing"
)

type syntheticAccess struct {
	syntheticInspection
	verify   func(sshx.HostKey, sshx.AccessCredentials) error
	attempts int
}

func (a *syntheticAccess) VerifyAccess(_ context.Context, target netip.AddrPort, pin sshx.HostKey, in sshx.AccessCredentials) error {
	a.attempts++
	if target != a.target {
		panic("different synthetic target")
	}
	return a.verify(pin, in)
}
func verificationInput(l *lab, id int64) Input {
	in := keyInput(l, id)
	delete(in.Identity, "server_id")
	in.ID = strconv.FormatInt(id, 10)
	in.Identity["username"] = json.RawMessage(`"fixture"`)
	in.Identity["method"] = json.RawMessage(`"password"`)
	in.Identity["password"] = json.RawMessage(`"synthetic-only-password"`)
	return in
}

func TestVerifiedAccessPolicyAndCredentialWipe(t *testing.T) {
	l := fixture(t)
	u, session := elevated(l)
	card := hostKeyCard(l, "127.0.0.1", 12222)
	proof := pinProof('v')
	fake := &syntheticAccess{syntheticInspection: syntheticInspection{target: netip.MustParseAddrPort("127.0.0.1:12222"), run: func() (sshx.HostKey, error) { return proof, nil }}}
	l.hostKeys = fake
	ctx := AuditContext(t.Context(), "server.access_verify", "", "192.0.2.1")
	_, e := l.VerifyServerAccess(ctx, session, func() (Input, error) { return verificationInput(l, card.ID), nil })
	wantCode(t, e, "conflict_state")
	if fake.attempts != 0 {
		t.Fatal("no pin allowed credentials")
	}
	_, e = l.AcceptHostKey(t.Context(), session, func() (Input, error) { return pinInput(l, card.ID, sshx.HostKey{}, proof), nil })
	if e != nil {
		t.Fatal(e)
	}
	for _, x := range []struct {
		edit func(Input)
		want string
	}{
		{func(i Input) { i.Identity["method"] = json.RawMessage(`"other"`) }, "invalid_json"},
		{func(i Input) { i.Identity["username"] = json.RawMessage(`"a b"`) }, "username_invalid"},
		{func(i Input) { i.Identity["password"] = json.RawMessage(`null`) }, "credential_invalid"},
		{func(i Input) { i.Identity["password"] = json.RawMessage(`""`) }, "credential_invalid"},
		{func(i Input) { i.Identity["password"] = json.RawMessage(strconv.Quote(strings.Repeat("x", 1025))) }, "credential_invalid"},
		{func(i Input) { i.Identity["password"] = json.RawMessage(`"\u0000"`) }, "credential_invalid"},
		{func(i Input) {
			i.Identity["endpoint_revision"] = json.RawMessage(strconv.Quote(strings.Repeat("a", 64)))
		}, "conflict_state"},
		{func(i Input) { i.Identity["private_key"] = json.RawMessage(`"irrelevant"`) }, "invalid_json"},
	} {
		in := verificationInput(l, card.ID)
		x.edit(in)
		_, e = l.VerifyServerAccess(ctx, session, func() (Input, error) { return in, nil })
		wantCode(t, e, x.want)
	}
	if fake.attempts != 0 {
		t.Fatal("invalid verification contacted synthetic peer")
	}
	// Every result category is fixed; no arbitrary peer text is exposed.
	for _, tc := range []struct {
		err  error
		code string
	}{
		{nil, ""}, {sshx.ErrAccessRejected, "auth_failed"}, {sshx.ErrAccessLimited, "rate_limited"}, {sshx.ErrAccessCredential, "credential_invalid"}, {sshx.ErrHostKeyBusy, "rate_limited"}, {sshx.ErrHostKeyDenied, "outbound_denied"}, {errors.New("private-peer-canary"), "hostkey_check_failed"}, {sshx.ErrPinnedKeyMismatch, "host_key_mismatch"},
	} {
		var retained []byte
		in := verificationInput(l, card.ID)
		raw := in.Identity["password"]
		fake.verify = func(pin sshx.HostKey, c sshx.AccessCredentials) error {
			if pin != proof || c.Username != "fixture" || c.Method != "password" || string(c.Secret.Reveal()) != "synthetic-only-password" {
				t.Fatal("wrong synthetic verifier input")
			}
			retained = c.Secret.Reveal()
			return tc.err
		}
		got, err := l.VerifyServerAccess(ctx, session, func() (Input, error) { return in, nil })
		if tc.code != "" {
			wantCode(t, err, tc.code)
		} else if err != nil || got.Data.(map[string]bool)["verified"] != true {
			t.Fatal("valid synthetic proof did not complete", err)
		}
		for _, v := range append(retained, raw...) {
			if v != 0 {
				t.Fatal("mutable credential copy not wiped")
			}
		}
	}
	l.tx(func(tx *store.AuthTx) error {
		d, e := tx.InventoryDetail(card.ID)
		if d.Status != "host_key_mismatch" || d.HostKey.Fingerprint != proof.Fingerprint {
			t.Fatal("mismatch lost original pin")
		}
		return e
	})
	entries, _, e := l.db.ListAudit(ctx, audit.Filter{}, store.Page{Limit: 200})
	if e != nil {
		t.Fatal(e)
	}
	data, e := json.Marshal(entries)
	if e != nil || strings.Contains(string(data), "synthetic-only-password") || strings.Contains(string(data), "private-peer-canary") {
		t.Fatal("secret or peer error in audit")
	}
	fake.verify = func(pin sshx.HostKey, c sshx.AccessCredentials) error {
		l.tx(func(tx *store.AuthTx) error { _, e := tx.DeleteSession(digest(session), u.ID); return e })
		return nil
	}
	_, e = l.VerifyServerAccess(ctx, session, func() (Input, error) { return verificationInput(l, card.ID), nil })
	wantCode(t, e, "unauthenticated")
}

func TestVerifiedAccessInputClosedShape(t *testing.T) {
	l := fixture(t)
	card := hostKeyCard(l, "127.0.0.1", 12222)
	keyInput := func() Input {
		in := verificationInput(l, card.ID)
		delete(in.Identity, "password")
		in.Identity["method"] = json.RawMessage(`"key"`)
		in.Identity["private_key"] = json.RawMessage(`"synthetic-format-only"`)
		in.Identity["passphrase"] = json.RawMessage(`""`)
		return in
	}
	_, _, creds, e := parseAccessInput(keyInput())
	if e != nil || creds.Method != "key" || len(creds.Passphrase.Reveal()) != 0 || string(creds.Secret.Reveal()) != "synthetic-format-only" {
		t.Fatal("valid shape rejected")
	}
	creds.Secret.Wipe()
	creds.Passphrase.Wipe()
	for _, tc := range []struct {
		edit func(*Input)
		code string
	}{
		{func(i *Input) { i.ID = "0" }, "not_found"},
		{func(i *Input) { i.Identity["method"] = json.RawMessage(`null`) }, "invalid_json"},
		{func(i *Input) {
			delete(i.Identity, "passphrase")
			i.Identity["password"] = json.RawMessage(`"ignored"`)
		}, "invalid_json"},
		{func(i *Input) { i.Identity["private_key"] = json.RawMessage(`""`) }, "credential_invalid"},
		{func(i *Input) { i.Identity["passphrase"] = json.RawMessage(`null`) }, "credential_invalid"},
		{func(i *Input) { i.Identity["passphrase"] = json.RawMessage(strconv.Quote(strings.Repeat("x", 1025))) }, "credential_invalid"},
		{func(i *Input) { i.Identity["passphrase"] = json.RawMessage(`"\u0000"`) }, "credential_invalid"},
	} {
		in := keyInput()
		tc.edit(&in)
		_, _, _, e := parseAccessInput(in)
		wantCode(t, e, tc.code)
	}
}
