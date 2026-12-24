package httpapi

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"servox/internal/audit"
	"servox/internal/store"
	"servox/internal/validate"
	"strconv"
	"strings"
	"testing"
	"time"
)

func selectedHostKeyCard(t *testing.T, f catalogFixture, id int64) string {
	t.Helper()
	r := f.call("GET", "servers/"+strconv.FormatInt(id, 10), "", "owner")
	var detail store.InventoryDetail
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &detail) != nil || !validate.EndpointRevision(detail.EndpointRevision) {
		t.Fatal("missing local card revision")
	}
	return `{"server_id":"` + strconv.FormatInt(id, 10) + `","endpoint_revision":"` + detail.EndpointRevision + `"}`
}
func TestHostKeyHTTPDefaultDenyAndRoleChecks(t *testing.T) {
	t.Run("BUG-43: only authorized known targets are bound to denied audit events", func(t *testing.T) {
		f := catalogHTTP(t)
		create := f.call("POST", "servers", `{"name":"fixture-host","host":"127.0.0.1","port":2222}`, "owner")
		var card store.InventoryServer
		if create.Code != 201 || json.Unmarshal(create.Body.Bytes(), &card) != nil {
			t.Fatal("synthetic card creation")
		}
		payload := selectedHostKeyCard(t, f, card.ID)
		for _, tc := range []struct {
			cookie, body, code string
			status             int
		}{
			{"", payload, "unauthenticated", 401}, {"observer", payload, "forbidden", 403}, {"operator", payload, "forbidden", 403}, {"stale", payload, "step_up_required", 403},
			{"owner", `{}`, "server_id_invalid", 400}, {"owner", `{"server_id":7}`, "server_id_invalid", 400}, {"owner", `{"host":"127.0.0.1","port":2222}`, "invalid_json", 400},
			{"owner", `{"server_id":"99999","endpoint_revision":"` + strings.Repeat("a", 64) + `"}`, "not_found", 404}, {"owner", `{"server_id":"` + strconv.FormatInt(card.ID, 10) + `"}`, "invalid_json", 400}, {"owner", `{"server_id":"` + strconv.FormatInt(card.ID, 10) + `","endpoint_revision":"` + strings.Repeat("0", 64) + `"}`, "conflict_state", 409}, {"owner", payload, "outbound_denied", 403},
		} {
			r := f.call("POST", "servers/hostkey-scan", tc.body, tc.cookie)
			if r.Code != tc.status || !strings.Contains(r.Body.String(), tc.code) {
				t.Errorf("status for %s: %d want %d", tc.cookie, r.Code, tc.status)
			}
		}
		created := f.call("POST", "tokens", `{"name":"fixture","role":"admin"}`, "owner")
		var token struct{ Token string }
		if created.Code != 201 || json.Unmarshal(created.Body.Bytes(), &token) != nil || token.Token == "" {
			t.Fatal("synthetic bearer issuance")
		}
		if r := f.call("POST", "servers/hostkey-scan", payload, "Bearer "+token.Token); r.Code != 403 {
			t.Fatal("API key unexpectedly allowed to inspect host")
		}
		got := f.call("GET", "servers/"+strconv.FormatInt(card.ID, 10), "", "observer")
		var detail store.InventoryDetail
		if got.Code != 200 || json.Unmarshal(got.Body.Bytes(), &detail) != nil || detail.RecordedFacts != (store.RecordedFacts{}) || !strings.Contains(got.Body.String(), "\"recorded_facts\"") {
			t.Fatal("detail must expose empty historical facts")
		}
		if got = f.call("GET", "servers", "", "observer"); strings.Contains(got.Body.String(), "recorded_facts") {
			t.Fatal("detail-only projection leaked to collection")
		}
		items, _, e := f.db.ListAudit(t.Context(), audit.Filter{Action: "server.hostkey_check"}, store.Page{Limit: 30})
		if e != nil {
			t.Fatal(e)
		}
		known := 0
		for _, item := range items {
			if item.ServerID != 0 {
				known++
				if item.ServerID != card.ID || item.EntityID != card.ID || (item.Details.Status != 403 && item.Details.Status != 409) {
					t.Fatal("incorrect known target audit")
				}
			} else if item.EntityID != 0 {
				t.Fatal("unknown target attached")
			}
		}
		if known != 2 {
			t.Fatal("known denied target correlation missing", known)
		}

	})
}

func TestHostKeyHTTPAllowedFixtureDoesNotExposePeerOrChangeCard(t *testing.T) {
	t.Run("BUG-43: failed and rate limited inspections retain the known target", func(t *testing.T) {
		l, e := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal("synthetic listener")
		}
		defer func() { _ = l.Close() }()
		target := netip.MustParseAddrPort(l.Addr().String())
		const canary = "private-fixture-peer-contents"
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			c, e := l.Accept()
			if e != nil {
				return
			}
			defer func() { _ = c.Close() }()
			_, _ = c.Write([]byte(canary + "\r\n"))
		}()
		f := catalogHTTP(t, target)
		create := f.call("POST", "servers", `{"name":"fixture-loopback","host":"127.0.0.1","port":`+strconv.Itoa(int(target.Port()))+`}`, "owner")
		var card store.InventoryServer
		if create.Code != 201 || json.Unmarshal(create.Body.Bytes(), &card) != nil {
			t.Fatal("fixture card creation")
		}
		payload := selectedHostKeyCard(t, f, card.ID)
		r := f.call("POST", "servers/hostkey-scan", payload, "owner")
		if r.Code != 502 || !strings.Contains(r.Body.String(), "hostkey_check_failed") || strings.Contains(r.Body.String(), canary) || strings.Contains(f.logs.String(), canary) {
			t.Fatalf("incorrect diagnostic category: %d", r.Code)
		}
		select {
		case <-stopped:
		case <-time.After(2 * time.Second):
			t.Fatal("fixture not reached")
		}
		if r = f.call("POST", "servers/hostkey-scan", payload, "owner"); r.Code != 429 || r.Header().Get("Retry-After") != "10" {
			t.Fatal("cooldown not enforced")
		}
		lookup := f.call("GET", "servers/"+strconv.FormatInt(card.ID, 10), "", "owner")
		var detail store.InventoryDetail
		if lookup.Code != 200 || json.Unmarshal(lookup.Body.Bytes(), &detail) != nil || detail.ID != card.ID || detail.Status != "unknown" || !detail.InventoryOnly {
			t.Fatal("proof modified card")
		}
		items, n, e := f.db.ListAudit(t.Context(), audit.Filter{Action: "server.hostkey_check"}, store.Page{Limit: 10})
		if e != nil || n != 2 {
			t.Fatal("rejected check audits missing", n, e)
		}
		for _, item := range items {
			if item.ServerID != card.ID || item.EntityID != card.ID {
				t.Fatal("terminal error not linked to the known server")
			}
			b, _ := json.Marshal(item)
			if strings.Contains(string(b), canary) {
				t.Fatal("peer text in audit")
			}
		}

	})
}

func TestHostKeyHTTPCanceledIntentHasTerminalEvent(t *testing.T) {
	t.Run("BUG-44: actual canceled handshake retains one terminal event", func(t *testing.T) {
		l, e := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal("synthetic loopback listener")
		}
		defer func() { _ = l.Close() }()
		target := netip.MustParseAddrPort(l.Addr().String())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		accepted := make(chan bool, 1)
		go func() {
			raw, e := l.Accept()
			if e != nil {
				accepted <- false
				return
			}
			defer func() { _ = raw.Close() }()
			_ = raw.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, e = bufio.NewReader(raw).ReadString('\n')
			cancel()
			accepted <- e == nil
		}()
		f := catalogHTTP(t, target)
		create := f.call("POST", "servers", `{"name":"cancel-fixture","host":"127.0.0.1","port":`+strconv.Itoa(int(target.Port()))+`}`, "owner")
		var card store.InventoryServer
		if create.Code != 201 || json.Unmarshal(create.Body.Bytes(), &card) != nil {
			t.Fatal("synthetic card creation")
		}
		payload := selectedHostKeyCard(t, f, card.ID)
		r := f.callCtx(ctx, "POST", "servers/hostkey-scan", payload, "owner")
		if strings.Contains(r.Body.String(), "fingerprint") || ctx.Err() != context.Canceled {
			t.Fatal("canceled proof was returned")
		}
		select {
		case ok := <-accepted:
			if !ok {
				t.Fatal("fixture did not see key exchange start")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("fixture not reached")
		}
		start, n, e := f.db.ListAudit(t.Context(), audit.Filter{Action: "server.hostkey_check_started"}, store.Page{Limit: 10})
		if e != nil || n != 1 || start[0].ServerID != card.ID {
			t.Fatal("missing committed intent", n, e)
		}
		items, n, e := f.db.ListAudit(t.Context(), audit.Filter{Action: "server.hostkey_check"}, store.Page{Limit: 10})
		if e != nil || n != 1 || items[0].Details.Status != 499 || items[0].Result != "error" || items[0].ServerID != card.ID || items[0].EntityID != card.ID {
			t.Fatal("canceled request lost terminal audit", n, e)
		}

	})
}
