package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"servox/internal/audit"
	"servox/internal/auth"
	"servox/internal/store"
	"strconv"
	"strings"
	"testing"
)

func TestHostKeyTrustAndVerifyHTTPDefaultDeny(t *testing.T) {
	f := catalogHTTP(t)
	create := f.call("POST", "servers", `{"name":"synthetic-trust","host":"127.0.0.1","port":2222}`, "owner")
	var card store.InventoryServer
	if create.Code != 201 || json.Unmarshal(create.Body.Bytes(), &card) != nil {
		t.Fatal("fixture card")
	}
	base := "servers/" + strconv.FormatInt(card.ID, 10)
	detailResponse := f.call("GET", base, "", "owner")
	var detail store.InventoryDetail
	if detailResponse.Code != 200 || json.Unmarshal(detailResponse.Body.Bytes(), &detail) != nil || detail.HostKey != (store.HostKeyPin{}) || detail.JumpTopology.TopologyState != "direct" {
		t.Fatal("missing local trust projection")
	}
	pinBody := `{"endpoint_revision":"` + detail.EndpointRevision + `","fingerprint":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","key_type":"ssh-ed25519","previous_fingerprint":"","previous_key_type":""}`
	verifyBody := `{"endpoint_revision":"` + detail.EndpointRevision + `","username":"fixture","method":"password","password":"synthetic-only-canary"}`
	for _, tc := range []struct {
		path, body, cookie, code string
		status                   int
	}{
		{base + "/hostkey/accept", pinBody, "observer", "forbidden", 403},
		{base + "/hostkey/accept", pinBody, "stale", "step_up_required", 403},
		{base + "/hostkey/accept", pinBody, "owner", "outbound_denied", 403},
		{base + "/hostkey/accept", `{}`, "owner", "invalid_json", 400},
		{base + "/hostkey/accept", strings.Replace(pinBody, "ssh-ed25519", "unknown", 1), "owner", "key_type_invalid", 400},
		{base + "/hostkey/accept", strings.Replace(pinBody, "SHA256:", "SHA512:", 1), "owner", "fingerprint_invalid", 400},
		{base + "/verify-access", verifyBody, "observer", "forbidden", 403},
		{base + "/verify-access", verifyBody, "stale", "step_up_required", 403},
		{base + "/verify-access", verifyBody, "owner", "outbound_denied", 403},
		{base + "/verify-access", verifyBody, "", "unauthenticated", 401},
		{base + "/verify-access", `{}`, "owner", "invalid_json", 400},
		{base + "/verify-access", strings.Replace(verifyBody, "password\"", "private_key\"", 1), "owner", "invalid_json", 400},
	} {
		r := f.call("POST", tc.path, tc.body, tc.cookie)
		if r.Code != tc.status || !strings.Contains(r.Body.String(), tc.code) || strings.Contains(r.Body.String(), "synthetic-only-canary") {
			t.Errorf("path %s expected %d/%s got %d", tc.path, tc.status, tc.code, r.Code)
		}
	}
	records, _, e := f.db.ListAudit(t.Context(), audit.Filter{}, store.Page{Limit: 100})
	raw, e2 := json.Marshal(records)
	if e != nil || e2 != nil || strings.Contains(string(raw), "synthetic-only-canary") || strings.Contains(f.logs.String(), "synthetic-only-canary") {
		t.Fatal("credentials in audit or log")
	}
	detailResponse = f.call("GET", base, "", "owner")
	if json.Unmarshal(detailResponse.Body.Bytes(), &detail) != nil || detail.HostKey != (store.HostKeyPin{}) || detail.Status != "unknown" {
		t.Fatal("denied operation changed local trust")
	}
}

func TestVerifiedAccessRequiresActualTLSAndBoundedBody(t *testing.T) {
	r := httptest.NewRequest("POST", "http://panel.invalid/api/v1/servers/1/verify-access", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	if credentialTransport(r, Options{BaseURL: "https://panel.invalid"}) {
		t.Fatal("configured URL accepted as actual TLS")
	}
	r.Header.Set("X-Forwarded-Proto", "https")
	if credentialTransport(r, Options{}) {
		t.Fatal("untrusted proxy accepted")
	}
	o := Options{BehindProxy: true, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	if !credentialTransport(r, o) {
		t.Fatal("explicit trusted TLS termination rejected")
	}
	r.Header.Add("X-Forwarded-Proto", "http")
	if credentialTransport(r, o) {
		t.Fatal("ambiguous proxy claim accepted")
	}
	r = httptest.NewRequest("POST", "https://panel.invalid/api/v1/servers/1/verify-access", nil)
	if !credentialTransport(r, Options{}) {
		t.Fatal("direct TLS rejected")
	}
	rt := route{fields: "endpoint_revision username method password private_key passphrase"}
	for _, tc := range []struct {
		query, body string
		status      int
	}{
		{"", "{}", 0}, {"?host=127.0.0.1", "{}", 400}, {"", "[" + strings.Repeat("x", 32768) + "]", 413}, {"", "{\"password\":\"\xff\"}", 400}, {"", "{\"password\":\"test\",\"password\":\"test\"}", 400},
	} {
		req := httptest.NewRequest("POST", "https://panel.invalid/api/v1/servers/1/verify-access"+tc.query, strings.NewReader(tc.body))
		_, e := readAccessInput(req, rt, "1")
		if tc.status == 0 {
			if e != nil {
				t.Fatal(e)
			}
		} else if e == nil || auth.MapError(e).Status != tc.status {
			t.Errorf("expected input status %d", tc.status)
		}
	}
}
