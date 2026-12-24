package auth

import (
	"encoding/json"
	"net/netip"
	"servox/internal/audit"
	"servox/internal/sshx"
	"servox/internal/store"
	"strconv"
	"testing"
	"time"
)

func draftInput(l *lab, id int64, name, revision, expected string) Input {
	in := Input{ID: strconv.FormatInt(id, 10), Identity: map[string]json.RawMessage{}}
	for k, v := range map[string]string{"endpoint_revision": revision, "confirm_name": name} {
		in.Identity[k] = json.RawMessage(strconv.Quote(v))
	}
	if expected != "" {
		in.Identity["expected_fingerprint"] = json.RawMessage(strconv.Quote(expected))
	}
	return in
}

func TestInventoryServiceKeySessionAndAudit(t *testing.T) {
	l := fixture(t)
	_, session := elevated(l)
	card, pin := pinnedTrustFixture(l, "127.0.0.1")
	p := &syntheticInspection{target: netip.MustParseAddrPort("127.0.0.1:12222"), run: func() (sshx.HostKey, error) { t.Fatal("draft operations reached SSH"); return sshx.HostKey{}, nil }}
	l.hostKeys = p
	var revision string
	l.tx(func(tx *store.AuthTx) error {
		v, e := tx.InventoryDetail(card.ID)
		revision = v.EndpointRevision
		return e
	})
	issue := draftInput(l, card.ID, card.Name, revision, "")
	ctx := AuditContext(t.Context(), "server.service_key_issue", "", "")
	got, e := l.Protected(ctx, session, "servers.service-key.issue", func() (Input, error) { return issue, nil })
	if e != nil {
		t.Fatal(e)
	}
	draft := got.Data.(store.ServiceKeyDraft)
	if draft.State != "local_only" {
		t.Fatal("no local draft")
	}
	_, e = l.AcceptHostKey(t.Context(), session, func() (Input, error) { return pinInput(l, card.ID, pin, pinProof('n')), nil })
	wantCode(t, e, "conflict_state")
	if p.calls != 0 {
		t.Fatal("blocked pin contacted SSH")
	}
	if _, e = l.Protected(t.Context(), "", "servers.service-key.get", func() (Input, error) { t.Fatal("anonymous body read"); return Input{}, nil }); MapError(e).Status != 401 {
		t.Fatal("anonymous read allowed")
	}
	l.clock.Advance(10 * time.Minute)
	_, e = l.Protected(t.Context(), session, "servers.service-key.discard", func() (Input, error) { t.Fatal("stale session read body"); return Input{}, nil })
	wantCode(t, e, "step_up_required")
	items, n, e := l.db.ListAudit(t.Context(), audit.Filter{Action: "server.service_key_issue"}, store.Page{Limit: 10})
	if e != nil || n != 1 || items[0].ServerID != card.ID || items[0].Result != "ok" {
		t.Fatal("missing bound audit")
	}
}

func TestInventoryServiceKeyAuditRollbackAndValidation(t *testing.T) {
	for _, mode := range []string{"issue", "discard"} {
		t.Run(mode, func(t *testing.T) {
			l := fixture(t)
			_, session := elevated(l)
			card, _ := pinnedTrustFixture(l, "127.0.0.1")
			var current store.ServiceKeyDraft
			l.tx(func(tx *store.AuthTx) error {
				var e error
				current, e = tx.ServiceKeyDraft(card.ID)
				if e == nil && mode == "discard" {
					current, e = tx.IssueServiceKeyDraft(card.ID, current.EndpointRevision, card.Name, l.key, l.now())
				}
				return e
			})
			op := "servers.service-key." + mode
			input := draftInput(l, card.ID, card.Name, current.EndpointRevision, current.Fingerprint)
			for _, tc := range []struct {
				edit func(*Input)
				code string
			}{
				{func(i *Input) { i.ID = "0" }, "not_found"},
				{func(i *Input) { delete(i.Identity, "endpoint_revision") }, "invalid_json"},
				{func(i *Input) { i.Identity["endpoint_revision"] = json.RawMessage(`"bad"`) }, "invalid_json"},
				{func(i *Input) { i.Identity["confirm_name"] = json.RawMessage(`""`) }, "confirmation_required"},
				{func(i *Input) { i.Identity["confirm_name"] = json.RawMessage(`"other"`) }, "confirmation_required"},
			} {
				altered := draftInput(l, card.ID, card.Name, current.EndpointRevision, current.Fingerprint)
				tc.edit(&altered)
				_, e := l.Protected(t.Context(), session, op, func() (Input, error) { return altered, nil })
				wantCode(t, e, tc.code)
			}
			if mode == "discard" {
				altered := draftInput(l, card.ID, card.Name, current.EndpointRevision, "bad")
				_, e := l.Protected(t.Context(), session, op, func() (Input, error) { return altered, nil })
				wantCode(t, e, "fingerprint_invalid")
			}
			if _, e := l.Protected(t.Context(), session, "servers.service-key.get", func() (Input, error) { return Input{ID: input.ID}, nil }); e != nil {
				t.Fatal(e)
			}
			if e := l.fault("audit-write"); e != nil {
				t.Fatal(e)
			}
			ctx := AuditContext(t.Context(), "server.service_key_"+mode, "", "")
			got, e := l.Protected(ctx, session, op, func() (Input, error) { return input, nil })
			if MapError(e).Status != 500 || got.Data != nil {
				t.Fatal("audit failure published draft")
			}
			l.tx(func(tx *store.AuthTx) error {
				v, e := tx.ServiceKeyDraft(card.ID)
				if e != nil || v != current {
					t.Fatal("audit rollback failed")
				}
				return e
			})
		})
	}
}

func TestInventoryServiceKeyUnknownOperationRefused(t *testing.T) {
	l := fixture(t)
	l.tx(func(tx *store.AuthTx) error {
		_, e := l.serviceKey(tx, access{}, "servers.service-key.unknown", Input{})
		wantCode(t, e, "not_found")
		return nil
	})
}

func TestInventoryServiceKeyKnownTargetReadFailure(t *testing.T) {
	l := fixture(t)
	_, session := elevated(l)
	if e := l.fault("read-service-key-card"); e != nil {
		t.Fatal(e)
	}
	ctx := AuditContext(t.Context(), "server.service_key_issue", "", "")
	_, e := l.Protected(ctx, session, "servers.service-key.issue", func() (Input, error) { return Input{ID: "1"}, nil })
	if e == nil || MapError(e).Status != 500 {
		t.Fatal("failed committed card lookup allowed")
	}
	if e = l.FailedAudit(ctx, 500); e != nil {
		t.Fatal(e)
	}
	items, n, e := l.db.ListAudit(t.Context(), audit.Filter{Action: "server.service_key_issue"}, store.Page{Limit: 10})
	if e != nil || n != 1 || items[0].ServerID != 0 || items[0].EntityID != 0 {
		t.Fatal("failed lookup speculatively bound card")
	}
}
