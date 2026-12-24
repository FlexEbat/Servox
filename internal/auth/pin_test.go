package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"servox/internal/audit"
	"servox/internal/sshx"
	"servox/internal/store"
	"servox/internal/validate"
	"strconv"
	"strings"
	"testing"
)

func pinProof(b byte) sshx.HostKey {
	return sshx.HostKey{Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString([]byte(strings.Repeat(string(b), 32))), KeyType: "ssh-ed25519"}
}

func pinInput(l *lab, id int64, old, new sshx.HostKey) Input {
	raw := keyInput(l, id)
	delete(raw.Identity, "server_id")
	raw.ID = strconv.FormatInt(id, 10)
	for name, value := range map[string]string{"previous_fingerprint": old.Fingerprint, "previous_key_type": old.KeyType, "fingerprint": new.Fingerprint, "key_type": new.KeyType} {
		raw.Identity[name] = json.RawMessage(strconv.Quote(value))
	}
	return raw
}

func TestHostKeyPinExplicitAndMismatch(t *testing.T) {
	l := fixture(t)
	_, session := elevated(l)
	card := hostKeyCard(l, "127.0.0.1", 12222)
	first, second := pinProof('a'), pinProof('b')
	proof := first
	p := &syntheticInspection{target: netip.MustParseAddrPort("127.0.0.1:12222"), run: func() (sshx.HostKey, error) { return proof, nil }}
	l.hostKeys = p
	ctx := AuditContext(t.Context(), "server.hostkey_accept", "", "192.0.2.1")
	accept := func(in Input) error {
		_, err := l.AcceptHostKey(ctx, session, func() (Input, error) { return in, nil })
		return err
	}
	lookup := func() store.InventoryDetail {
		var got store.InventoryDetail
		l.tx(func(tx *store.AuthTx) error { var err error; got, err = tx.InventoryDetail(card.ID); return err })
		return got
	}
	stale := pinInput(l, card.ID, sshx.HostKey{}, first)
	if err := accept(stale); err != nil {
		t.Fatal(err)
	}
	got := lookup()
	if got.HostKey.Fingerprint != first.Fingerprint || got.HostKey.KeyType != first.KeyType || got.HostKey.PinnedAt == "" || !got.InventoryOnly || got.Status != "unknown" {
		t.Fatal("pin not persisted safely")
	}
	wantCode(t, accept(stale), "conflict_state")
	if p.calls != 1 {
		t.Fatal("stale acceptance contacted fixture")
	}
	proof = second
	_, err := l.CheckHostKey(AuditContext(t.Context(), "server.hostkey_check", "", "192.0.2.1"), session, func() (Input, error) { return keyInput(l, card.ID), nil })
	if err != nil {
		t.Fatal(err)
	}
	got = lookup()
	if got.Status != "host_key_mismatch" || got.HostKey.Fingerprint != first.Fingerprint {
		t.Fatal("mismatch replaced pinned key")
	}
	wantCode(t, accept(pinInput(l, card.ID, first, first)), "host_key_mismatch")
	if lookup().HostKey.Fingerprint != first.Fingerprint {
		t.Fatal("mismatch changed pin")
	}
	if err = accept(pinInput(l, card.ID, first, second)); err != nil {
		t.Fatal(err)
	}
	got = lookup()
	if got.HostKey.Fingerprint != second.Fingerprint || got.Status != "unknown" {
		t.Fatal("verified replacement failed")
	}
	l.tx(func(tx *store.AuthTx) error {
		_, e := tx.SaveInventoryServer(card.ID, validate.ServerInput{Name: card.Name, Host: "127.0.0.2", Port: 12222}, nil, l.now())
		if e != store.ErrInventoryConflict {
			t.Fatal("pinned card retargeted", e)
		}
		return nil
	})
	events, _, err := l.db.ListAudit(ctx, audit.Filter{Action: "server.host_key_changed"}, store.Page{Limit: 10})
	if err != nil || len(events) == 0 || events[0].ServerID != card.ID {
		t.Fatal("missing mismatch audit")
	}
}

func TestHostKeyPinRejectsUnknownAndRevokedProof(t *testing.T) {
	l := fixture(t)
	u, session := elevated(l)
	card := hostKeyCard(l, "127.0.0.1", 12222)
	proof := pinProof('a')
	p := &syntheticInspection{target: netip.MustParseAddrPort("127.0.0.1:12222"), run: func() (sshx.HostKey, error) {
		l.tx(func(tx *store.AuthTx) error { _, err := tx.DeleteSession(digest(session), u.ID); return err })
		return proof, nil
	}}
	l.hostKeys = p
	in := pinInput(l, card.ID, sshx.HostKey{}, proof)
	in.Identity["fingerprint"] = json.RawMessage(`"SHA256:bad"`)
	if _, err := l.AcceptHostKey(t.Context(), session, func() (Input, error) { return in, nil }); err == nil {
		t.Fatal("invalid fingerprint accepted")
	}
	if p.calls != 0 {
		t.Fatal("invalid fingerprint contacted fixture")
	}
	in = pinInput(l, card.ID, sshx.HostKey{}, proof)
	if _, err := l.AcceptHostKey(context.Background(), session, func() (Input, error) { return in, nil }); err == nil {
		t.Fatal("revoked session accepted")
	}
	l.tx(func(tx *store.AuthTx) error {
		d, e := tx.InventoryDetail(card.ID)
		if d.HostKey.Fingerprint != "" {
			t.Fatal("revoked proof persisted")
		}
		return e
	})
}
