package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"servox/internal/store"
	"strings"
	"testing"
	"time"
)

func TestRecordedFactsHTTPDefaultDenyAndIngress(t *testing.T) {
	f := catalogHTTP(t)
	const path = "servers/1/facts/inspect"
	if w := f.call("POST", "servers", `{"name":"Facts fixture","host":"127.0.0.1","port":2222}`, "owner"); w.Code != 201 {
		t.Fatal("fixture card", w.Code)
	}
	var d store.InventoryDetail
	if w := f.call("GET", "servers/1", "", "owner"); json.Unmarshal(w.Body.Bytes(), &d) != nil || w.Code != 200 {
		t.Fatal("fixture detail")
	}
	if d.FactsAvailable {
		t.Fatal("default capability enabled")
	}
	if e := f.db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
		return tx.AcceptHostKeyPin(d.ID, d.EndpointRevision, store.HostKeyPin{}, store.HostKeyPin{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}, time.Now())
	}); e != nil {
		t.Fatal(e)
	}
	if w := f.call("GET", "servers/1", "", "owner"); json.Unmarshal(w.Body.Bytes(), &d) != nil || d.FactsAvailable {
		t.Fatal("pinned default capability enabled")
	}
	body := fmt.Sprintf(`{"endpoint_revision":%q,"username":"fixture","method":"password","password":"synthetic-only-facts"}`, d.EndpointRevision)
	for _, tc := range []struct {
		who, body string
		status    int
	}{{"", "[", 401}, {"stale", body, 403}, {"observer", body, 403}, {"operator", body, 403}, {"owner", body, 403}, {"owner", `{"command":"arbitrary"}`, 400}} {
		w := f.call("POST", path, tc.body, tc.who)
		if w.Code != tc.status || strings.Contains(w.Body.String(), "synthetic-only-facts") {
			t.Fatal("wrong facts response", tc.who, w.Code, tc.status)
		}
	}
	for _, known := range []bool{false, true} {
		probe := &accessIngressProbe{remaining: strings.Repeat("x", 40*1024)}
		r := httptest.NewRequest("POST", "https://panel.invalid/api/v1/"+path, nil)
		r.Body = probe
		r.ContentLength = -1
		if known {
			r.ContentLength = int64(len(probe.remaining))
		}
		r.Header.Set("Origin", "https://panel.invalid")
		r.Header.Set("X-Servox-Request", "1")
		r.Header.Set("Cookie", "__Host-servox_session=catalog-fixture-owner")
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		expected := 4097
		if known {
			expected = 0
		}
		if w.Code != 413 || probe.count != expected || !probe.closed {
			t.Fatal("credential ingress not authorized/closed before body", w.Code, probe.count)
		}
	}
	req := httptest.NewRequest("POST", "http://panel.invalid/api/v1/"+path, strings.NewReader(body))
	req.Header.Set("Origin", "http://panel.invalid")
	req.Header.Set("X-Servox-Request", "1")
	req.Header.Set("Cookie", "servox_session=catalog-fixture-owner")
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatal("insecure facts accepted", w.Code)
	}
	if strings.Contains(f.logs.String(), "synthetic-only-facts") {
		t.Fatal("credential logged")
	}
}
