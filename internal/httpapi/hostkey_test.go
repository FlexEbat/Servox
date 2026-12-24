package httpapi

import (
	"encoding/json"
	"net"
	"net/netip"
	"servox/internal/audit"
	"servox/internal/store"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHostKeyHTTPDefaultDenyAndRoleChecks(t *testing.T) {
	f := catalogHTTP(t)
	create := f.call("POST", "servers", `{"name":"fixture-host","host":"127.0.0.1","port":2222}`, "owner")
	var card store.InventoryServer
	if create.Code != 201 || json.Unmarshal(create.Body.Bytes(), &card) != nil {
		t.Fatal("synthetic card creation")
	}
	payload := `{"server_id":"` + strconv.FormatInt(card.ID, 10) + `"}`
	for _, tc := range []struct {
		cookie, body, code string
		status             int
	}{
		{"", payload, "unauthenticated", 401}, {"observer", payload, "forbidden", 403}, {"operator", payload, "forbidden", 403}, {"stale", payload, "step_up_required", 403},
		{"owner", `{}`, "server_id_invalid", 400}, {"owner", `{"server_id":7}`, "server_id_invalid", 400}, {"owner", `{"host":"127.0.0.1","port":2222}`, "invalid_json", 400},
		{"owner", `{"server_id":"99999"}`, "not_found", 404}, {"owner", payload, "outbound_denied", 403},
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
}
func TestHostKeyHTTPAllowedFixtureDoesNotExposePeerOrChangeCard(t *testing.T) {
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
	payload := `{"server_id":"` + strconv.FormatInt(card.ID, 10) + `"}`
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
		b, _ := json.Marshal(item)
		if strings.Contains(string(b), canary) {
			t.Fatal("peer text in audit")
		}
	}
}
