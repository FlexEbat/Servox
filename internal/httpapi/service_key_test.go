package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"servox/internal/audit"
	"servox/internal/store"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestInventoryServiceKeyHTTPRoleTLSAndProjection(t *testing.T) {
	f := catalogHTTP(t)
	create := f.call("POST", "servers", `{"name":"Local key fixture","host":"127.0.0.1","port":2222}`, "owner")
	var card store.InventoryServer
	if create.Code != 201 || json.Unmarshal(create.Body.Bytes(), &card) != nil {
		t.Fatal("fixture card")
	}
	base := "servers/" + strconv.FormatInt(card.ID, 10)
	path := base + "/service-key"
	if r := f.call("GET", path, "", "owner"); r.Code != 409 {
		t.Fatal("unpinned projection")
	}
	var detail store.InventoryDetail
	if e := f.db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
		v, e := tx.InventoryDetail(card.ID)
		if e != nil {
			return e
		}
		if e = tx.AcceptHostKeyPin(card.ID, v.EndpointRevision, store.HostKeyPin{}, store.HostKeyPin{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}, time.Now()); e != nil {
			return e
		}
		detail, e = tx.InventoryDetail(card.ID)
		return e
	}); e != nil {
		t.Fatal(e)
	}
	issue := `{"endpoint_revision":"` + detail.EndpointRevision + `","confirm_name":"Local key fixture"}`
	for _, tc := range []struct {
		method, body, cookie string
		want                 int
	}{
		{"GET", "", "observer", 403}, {"GET", "", "operator", 403}, {"GET", "", "stale", 403}, {"GET", "", "", 401},
		{"POST", issue, "observer", 403}, {"POST", issue, "operator", 403}, {"POST", issue, "stale", 403}, {"POST", issue, "", 401},
		{"DELETE", issue, "observer", 403}, {"DELETE", issue, "stale", 403}, {"POST", `{"private_key":"not-a-supported-field"}`, "owner", 400},
	} {
		if r := f.call(tc.method, path, tc.body, tc.cookie); r.Code != tc.want {
			t.Fatalf("expected %d got %d", tc.want, r.Code)
		}
	}
	token := f.call("POST", "tokens", `{"name":"fixture catalog token","role":"admin","ip_allowlist":[]}`, "owner")
	var bearer struct{ Token string }
	if token.Code != 201 || json.Unmarshal(token.Body.Bytes(), &bearer) != nil || bearer.Token == "" {
		t.Fatal("fixture token")
	}
	if r := f.call("GET", path, "", "Bearer "+bearer.Token); r.Code != 403 {
		t.Fatal("bearer could read draft")
	}
	for _, method := range []string{"POST", "DELETE"} {
		req := httptest.NewRequest(method, "http://panel.invalid/api/v1/"+path, strings.NewReader(issue))
		req.Header.Set("Origin", "http://panel.invalid")
		req.Header.Set("X-Servox-Request", "1")
		req.Header.Set("Cookie", "servox_session=catalog-fixture-owner")
		req.Header.Set("X-Forwarded-Proto", "https")
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, req)
		if w.Code != 403 {
			t.Fatal("insecure mutation")
		}
	}
	var absent store.ServiceKeyDraft
	if r := f.call("GET", path, "", "owner"); r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &absent) != nil || absent.State != "absent" || absent.EndpointRevision != detail.EndpointRevision {
		t.Fatal("wrong absent DTO")
	}
	r := f.call("POST", path, issue, "owner")
	var draft store.ServiceKeyDraft
	var shape map[string]any
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &draft) != nil || json.Unmarshal(r.Body.Bytes(), &shape) != nil || len(shape) != 7 || draft.ProofAvailable || draft.LastProof != nil || draft.State != "local_only" || !strings.HasPrefix(draft.PublicKey, "ssh-ed25519 ") || draft.EndpointRevision == detail.EndpointRevision {
		t.Fatal("wrong issue DTO")
	}
	if r = f.call("POST", path, issue, "owner"); r.Code != 409 {
		t.Fatal("stale issue accepted")
	}
	deleteBody := `{"endpoint_revision":"` + draft.EndpointRevision + `","confirm_name":"Local key fixture","expected_fingerprint":"` + draft.Fingerprint + `"}`
	if r = f.call("DELETE", path, deleteBody, "owner"); r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &absent) != nil || absent.State != "absent" || absent.PublicKey != "" || absent.Fingerprint != "" || absent.CreatedAt != "" {
		t.Fatal("discard did not clear projection")
	}
	if r = f.call("GET", base, "", "owner"); r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &detail) != nil || detail.Status != "unknown" || !detail.InventoryOnly {
		t.Fatal("card changed operational state")
	}
	items, _, e := f.db.ListAudit(t.Context(), audit.Filter{}, store.Page{Limit: 100})
	if e != nil {
		t.Fatal(e)
	}
	encoded, e := json.Marshal(items)
	if e != nil || strings.Contains(string(encoded), draft.PublicKey) || strings.Contains(string(encoded), draft.Fingerprint) || strings.Contains(f.logs.String(), draft.PublicKey) || strings.Contains(f.logs.String(), draft.Fingerprint) {
		t.Fatal("key in audit/log")
	}
}

func TestInventoryServiceKeyKnownFailureAudit(t *testing.T) {
	t.Run("BUG-53: authorized known draft failures link only committed target", func(t *testing.T) {
		f := catalogHTTP(t)
		r := f.call("POST", "servers", `{"name":"Audit fixture","host":"127.0.0.1","port":2222}`, "owner")
		var card store.InventoryServer
		if r.Code != 201 || json.Unmarshal(r.Body.Bytes(), &card) != nil {
			t.Fatal("fixture card")
		}
		path := "servers/" + strconv.FormatInt(card.ID, 10) + "/service-key"
		var detail store.InventoryDetail
		if e := f.db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error { var e error; detail, e = tx.InventoryDetail(card.ID); return e }); e != nil {
			t.Fatal(e)
		}
		// Unpinned but known card is genuinely read-only to the draft endpoint.
		if w := f.call("GET", path, "", "owner"); w.Code != 409 {
			t.Fatal("known GET refusal")
		}
		// Set a synthetic local pin without any connection.
		if e := f.db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
			if e := tx.AcceptHostKeyPin(card.ID, detail.EndpointRevision, store.HostKeyPin{}, store.HostKeyPin{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}, time.Now()); e != nil {
				return e
			}
			var e error
			detail, e = tx.InventoryDetail(card.ID)
			return e
		}); e != nil {
			t.Fatal(e)
		}
		body := `{"endpoint_revision":"` + detail.EndpointRevision + `","confirm_name":"wrong fixture"}`
		if w := f.call("POST", path, body, "owner"); w.Code != 400 {
			t.Fatal("wrong name refusal")
		}
		if w := f.call("POST", path, body, "observer"); w.Code != 403 {
			t.Fatal("viewer refusal")
		}
		if w := f.call("POST", "servers/999999/service-key", body, "owner"); w.Code != 404 {
			t.Fatal("unknown target refusal")
		}
		if w := f.call("DELETE", path, `{"endpoint_revision":"`+detail.EndpointRevision+`","confirm_name":"wrong fixture","expected_fingerprint":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`, "owner"); w.Code != 400 {
			t.Fatal("discard refusal")
		}
		for _, action := range []string{"server.service_key_read", "server.service_key_issue", "server.service_key_discard"} {
			items, _, e := f.db.ListAudit(t.Context(), audit.Filter{Action: action}, store.Page{Limit: 20})
			if e != nil {
				t.Fatal(e)
			}
			wantCount := 1
			wantStatus := 400
			if action == "server.service_key_issue" {
				wantCount = 3
			}
			if action == "server.service_key_read" {
				wantStatus = 409
			}
			if len(items) != wantCount {
				t.Fatal("missing failure audits")
			}
			linked := 0
			for _, i := range items {
				if i.ServerID != 0 || i.EntityID != 0 {
					if i.ServerID != card.ID || i.EntityID != card.ID || i.ActorName != "owner" || i.Details.Status != wantStatus || i.Result != "error" {
						t.Fatal("unauthorized or speculative audit target")
					}
					linked++
				}
			}
			if linked != 1 {
				t.Fatalf("expected one bound failure for %s; got %d", action, linked)
			}
		}
	})
}

func TestInventoryServiceKeyReadTransport(t *testing.T) {
	t.Run("BUG-54: actual HTTPS or verified direct loopback metadata", func(t *testing.T) {
		for _, tc := range []struct {
			label, origin, peer, header, value string
			opts                               Options
			allow                              bool
		}{
			{"direct TLS", "https://panel.invalid", "192.0.2.1:1234", "", "", Options{}, true},
			{"trusted TLS proxy", "http://panel.invalid", "127.0.0.1:1234", "X-Forwarded-Proto", "https", Options{BehindProxy: true, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}, true},
			{"direct v4", "http://127.0.0.1:18080", "127.0.0.1:1234", "", "", Options{}, true},
			{"direct localhost", "http://localhost:18080", "127.0.0.1:1234", "", "", Options{BaseURL: "http://localhost:18080"}, true},
			{"direct v6", "http://[::1]:18080", "[::1]:1234", "", "", Options{}, true},
			{"nonloopback insecure", "http://panel.invalid", "192.0.2.1:1234", "", "", Options{}, false},
			{"spoof host", "http://localhost:18080", "192.0.2.1:1234", "", "", Options{}, false},
			{"spoof peer hostname", "http://panel.invalid", "127.0.0.1:1234", "", "", Options{}, false},
			{"untrusted https claim", "http://localhost", "127.0.0.1:1234", "X-Forwarded-Proto", "https", Options{}, false},
			{"forwarded client", "http://localhost", "127.0.0.1:1234", "Forwarded", "for=192.0.2.1", Options{}, false},
			{"proxy mode no TLS", "http://localhost", "127.0.0.1:1234", "", "", Options{BehindProxy: true}, false},
			{"configured other origin", "http://localhost", "127.0.0.1:1234", "", "", Options{BaseURL: "https://panel.invalid"}, false},
			{"invalid peer", "http://localhost", "bad", "", "", Options{}, false},
			{"zone peer", "http://localhost", "[::1%lo]:1234", "", "", Options{}, false},
			{"mapped host", "http://[::ffff:127.0.0.1]", "127.0.0.1:1234", "", "", Options{}, false},
		} {
			t.Run(tc.label, func(t *testing.T) {
				r := httptest.NewRequest("GET", tc.origin+"/api/v1/servers/1/service-key", nil)
				r.RemoteAddr = tc.peer
				if tc.header != "" {
					r.Header.Set(tc.header, tc.value)
				}
				if got := serviceKeyReadTransport(r, tc.opts); got != tc.allow {
					t.Fatal("incorrect public metadata transport decision")
				}
			})
		}
		bad := httptest.NewRequest("GET", "http://localhost/api/v1/servers/1/service-key", nil)
		bad.RemoteAddr = "127.0.0.1:1234"
		bad.Host = "localhost/path"
		if serviceKeyReadTransport(bad, Options{}) {
			t.Fatal("invalid canonical origin accepted")
		}
		f := catalogHTTP(t)
		r := f.call("POST", "servers", `{"name":"Transport fixture","host":"127.0.0.1","port":2222}`, "owner")
		var card store.InventoryServer
		if r.Code != 201 || json.Unmarshal(r.Body.Bytes(), &card) != nil {
			t.Fatal("fixture card")
		}
		if e := f.db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
			v, e := tx.InventoryDetail(card.ID)
			if e != nil {
				return e
			}
			return tx.AcceptHostKeyPin(card.ID, v.EndpointRevision, store.HostKeyPin{}, store.HostKeyPin{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}, time.Now())
		}); e != nil {
			t.Fatal(e)
		}
		path := "/api/v1/servers/" + strconv.FormatInt(card.ID, 10) + "/service-key"
		for _, tc := range []struct {
			origin, peer string
			want         int
		}{
			{"http://127.0.0.1:18080", "127.0.0.1:1234", 200},
			{"http://panel.invalid", "127.0.0.1:1234", 403},
			{"http://localhost:18080", "192.0.2.1:1234", 403},
		} {
			req := httptest.NewRequest("GET", tc.origin+path, nil)
			req.RemoteAddr = tc.peer
			req.Header.Set("Cookie", "servox_session=catalog-fixture-owner")
			w := httptest.NewRecorder()
			f.handler.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatal("incorrect actual GET transport status", w.Code)
			}
		}
	})
}
