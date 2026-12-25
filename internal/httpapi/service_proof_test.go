package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"servox/internal/store"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestServiceProofHTTPDefaultDenyExactFields(t *testing.T) {
	f := catalogHTTP(t)
	r := f.call("POST", "servers", `{"name":"Proof fixture","host":"127.0.0.1","port":2222}`, "owner")
	var card store.InventoryServer
	if r.Code != 201 || json.Unmarshal(r.Body.Bytes(), &card) != nil {
		t.Fatal("fixture card")
	}
	var draft store.ServiceKeyDraft
	if e := f.db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
		d, e := tx.InventoryDetail(card.ID)
		if e != nil {
			return e
		}
		return tx.AcceptHostKeyPin(card.ID, d.EndpointRevision, store.HostKeyPin{}, store.HostKeyPin{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}, time.Now())
	}); e != nil {
		t.Fatal(e)
	}
	path := "servers/" + strconv.FormatInt(card.ID, 10) + "/service-key"
	r = f.call("GET", path, "", "owner")
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &draft) != nil {
		t.Fatal("fixture projection")
	}
	r = f.call("POST", path, `{"endpoint_revision":"`+draft.EndpointRevision+`","confirm_name":"Proof fixture"}`, "owner")
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &draft) != nil {
		t.Fatal("fixture issue")
	}
	if draft.ProofAvailable || draft.LastProof != nil {
		t.Fatal("default enabled service proof")
	}
	body := `{"endpoint_revision":"` + draft.EndpointRevision + `","confirm_name":"Proof fixture","expected_fingerprint":"` + draft.Fingerprint + `"}`
	for _, tc := range []struct {
		cookie, body string
		want         int
	}{
		{"owner", body, 403}, {"stale", body, 403}, {"operator", body, 403}, {"observer", body, 403}, {"", body, 401},
		{"owner", `{}`, 400}, {"owner", strings.TrimSuffix(body, "}") + `,"username":"root"}`, 400},
		{"owner", strings.Repeat("x", 2049), 413},
	} {
		if w := f.call("POST", path+"/verify", tc.body, tc.cookie); w.Code != tc.want {
			t.Fatal("wrong proof response", tc.want, w.Code)
		}
	}
	token := f.call("POST", "tokens", `{"name":"fixture proof token","role":"admin","ip_allowlist":[]}`, "owner")
	var bearer struct{ Token string }
	if token.Code != 201 || json.Unmarshal(token.Body.Bytes(), &bearer) != nil || bearer.Token == "" {
		t.Fatal("fixture token")
	}
	if w := f.call("POST", path+"/verify", body, "Bearer "+bearer.Token); w.Code != 403 {
		t.Fatal("bearer could start proof")
	}
	req := httptest.NewRequest("POST", "http://panel.invalid/api/v1/"+path+"/verify", strings.NewReader(body))
	req.Header.Set("Origin", "http://panel.invalid")
	req.Header.Set("X-Servox-Request", "1")
	req.Header.Set("Cookie", "servox_session=catalog-fixture-owner")
	req.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatal("untrusted forwarded TLS")
	}
}

func TestServiceProofPhysicalIngressBound(t *testing.T) {
	for _, limit := range []int64{1024, 1 << 20} {
		f := catalogHTTPWithLimit(t, limit)
		for _, chunked := range []bool{false, true} {
			probe := &accessIngressProbe{remaining: strings.Repeat("x", 8192)}
			req := httptest.NewRequest("POST", "https://panel.invalid/api/v1/servers/1/service-key/verify", nil)
			req.Body = probe
			req.ContentLength = int64(len(probe.remaining))
			req.Header.Set("Cookie", "__Host-servox_session=catalog-fixture-owner")
			req.Header.Set("Origin", "https://panel.invalid")
			req.Header.Set("X-Servox-Request", "1")
			want := 0
			if chunked {
				req.ContentLength = -1
				want = int(min(limit, int64(maxServiceProofBody))) + 1
			}
			w := httptest.NewRecorder()
			f.handler.ServeHTTP(w, req)
			if w.Code != 413 || probe.count != want || !probe.closed {
				t.Fatal("physical service proof limit was not enforced", limit, chunked, w.Code, probe.count)
			}
		}
	}
}
