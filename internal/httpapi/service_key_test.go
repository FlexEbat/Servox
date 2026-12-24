package httpapi

import (
	"encoding/json"
	"net/http/httptest"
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
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &draft) != nil || json.Unmarshal(r.Body.Bytes(), &shape) != nil || len(shape) != 5 || draft.State != "local_only" || !strings.HasPrefix(draft.PublicKey, "ssh-ed25519 ") || draft.EndpointRevision == detail.EndpointRevision {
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
