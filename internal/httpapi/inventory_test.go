package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"servox/internal/audit"
	"servox/internal/auth"
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/internal/testutil"
	"servox/internal/validate"
)

type catalogFixture struct {
	call    func(m, path, body, cookie string) *httptest.ResponseRecorder
	callCtx func(ctx context.Context, m, path, body, cookie string) *httptest.ResponseRecorder
	db      *store.Store
	logs    *bytes.Buffer
	handler http.Handler
}

func catalogHTTP(t *testing.T, targets ...netip.AddrPort) catalogFixture {
	t.Helper()
	return catalogHTTPWithLimit(t, 4096, targets...)
}
func catalogHTTPWithLimit(t *testing.T, limit int64, targets ...netip.AddrPort) catalogFixture {
	t.Helper()
	db := testutil.Storage(t)
	key := secrets.New(make([]byte, 32))
	t.Cleanup(key.Wipe)
	svc := auth.New(db, key)
	svc.ConfigureHostKeys(targets)
	now := time.Now()
	logs := new(bytes.Buffer)
	e := db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
		for _, info := range []struct {
			name string
			role store.Role
			step bool
		}{{"owner", store.RoleAdmin, true}, {"stale", store.RoleAdmin, false}, {"operator", store.RoleOperator, false}, {"observer", store.RoleViewer, false}} {
			u, e := tx.CreateUser(store.NewUser{Profile: validate.UserInput{Username: info.name, Locale: "ru", Theme: "system", Timezone: "UTC"}, Role: info.role}, now)
			if e != nil {
				return e
			}
			if e = tx.SetSeed(u.ID, "fixture-marker", true, -1); e != nil {
				return e
			}
			id := sha256.Sum256([]byte("catalog-fixture-" + info.name))
			ss := store.Session{ID: hex.EncodeToString(id[:]), UserID: u.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)}
			if info.step {
				ss.StepUpUntil = now.Add(4 * time.Minute)
			}
			if e = tx.CreateSession(ss); e != nil {
				return e
			}
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	h := New(Options{Auth: svc, MaxBodyBytes: limit, Log: slog.New(slog.NewJSONHandler(logs, nil))})
	send := func(ctx context.Context, m, path, body, cookie string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(m, "https://panel.invalid/api/v1/"+path, strings.NewReader(body)).WithContext(ctx)
		r.RemoteAddr = "192.0.2.12:4400"
		r.Header.Set("X-Servox-Request", "1")
		r.Header.Set("Origin", "https://panel.invalid")
		if strings.HasPrefix(cookie, "Bearer ") {
			r.Header.Set("Authorization", cookie)
		} else if cookie != "" {
			r.Header.Set("Cookie", "__Host-servox_session=catalog-fixture-"+cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	return catalogFixture{func(m, path, body, cookie string) *httptest.ResponseRecorder {
		return send(t.Context(), m, path, body, cookie)
	}, send, db, logs, h}
}
func TestS4_1CatalogHTTPRolesAuditAndLiteralSearch(t *testing.T) {
	f := catalogHTTP(t)
	call := func(m, p, b, c string, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := f.call(m, p, b, c)
		if w.Code != status {
			t.Fatalf("%s %s: got %d want %d", m, p, w.Code, status)
		}
		return w
	}
	for _, p := range []string{"servers", "groups", "tags"} {
		call("GET", p, "", "", 401)
		call("GET", p, "", "observer", 200)
	}
	call("POST", "servers", "[", "observer", 403)
	call("POST", "groups", "{}", "operator", 403)
	call("POST", "groups", `{"name":" West ","position":2}`, "owner", 201)
	call("PATCH", "groups/1", `{"position":0}`, "owner", 200)
	call("POST", "groups", `{"name":false}`, "owner", 400)
	call("GET", "servers?q=one%0Atwo", "", "observer", 400)
	call("GET", "servers?q=%ZZ", "", "observer", 400)
	call("POST", "groups", "{\"name\":\"a"+string([]byte{0xff})+"b\"}", "owner", 400)
	call("GET", "groups?limit=1", "", "observer", 400)
	issued := call("POST", "tokens", `{"name":"inventory scope fixture","role":"admin","ip_allowlist":[]}`, "owner", 201)
	var bearer struct{ Token string }
	if json.Unmarshal(issued.Body.Bytes(), &bearer) != nil || bearer.Token == "" {
		t.Fatal("missing ephemeral token")
	}
	call("GET", "servers", "", "Bearer "+bearer.Token, 403)
	call("POST", "groups", `{"name":"west"}`, "owner", 409)
	call("POST", "groups", `{"name":"extra","position":-1}`, "owner", 400)
	card := call("POST", "servers", `{"name":" Café %_ ","host":"[2001:0db8::8]","port":2222,"country":"NL","group_id":"1","tags":["ops","db","db"],"description":"catalog-fixture-note"}`, "owner", 201)
	var dto map[string]any
	if json.Unmarshal(card.Body.Bytes(), &dto) != nil || len(dto) != 11 || dto["id"] != "1" || dto["group_id"] != "1" || dto["host"] != "2001:db8::8" || dto["name"] != "Café %_" || dto["inventory_only"] != true || dto["status"] != "unknown" || dto["maintenance_until"] != nil {
		t.Fatal("server response does not match the closed metadata contract")
	}
	out := call("GET", "servers?group_id=1&country=NL&tag=db&status=unknown&q=CAFE%CC%81%20%25_&page=1&limit=1", "", "observer", 200)
	var list struct {
		Items []store.InventoryServer
		Total int
	}
	if e := json.Unmarshal(out.Body.Bytes(), &list); e != nil || len(list.Items) != 1 || list.Total != 1 || list.Items[0].ID != 1 {
		t.Fatal("search did not return the card", e)
	}
	call("POST", "servers", `{"name":"cafe\u0301 %_","host":"db.invalid","port":1}`, "owner", 409)
	call("PATCH", "servers/1", `{"group_id":null,"tags":[],"name":"Renamed"}`, "owner", 200)
	call("GET", "servers/1", "", "observer", 200)
	call("GET", "tags", "", "operator", 200)
	call("DELETE", "groups/1", "", "owner", 204)
	for _, p := range []string{"servers/0", "servers/01", "servers/999"} {
		call("GET", p, "", "owner", 404)
	}
	for _, x := range []struct{ m, path, body string }{{"PATCH", "servers/1", `{"password":"fixture-denied"}`}, {"PATCH", "servers/1", `{"jump_server_id":"2"}`}, {"PATCH", "servers/1", `{"name":null}`}, {"PATCH", "servers/1", `{"host":42}`}, {"PATCH", "servers/1", `{"port":"22"}`}, {"PATCH", "servers/1", `{"group_id":1}`}, {"PATCH", "servers/1", `{"group_id":"001"}`}, {"PATCH", "servers/1", `{"group_id":"999"}`}, {"PATCH", "servers/1", `{"tags":[null]}`}, {"PATCH", "servers/1", `{"tags":null}`}, {"PATCH", "servers/1", `{"tags":["bad."]}`}, {"PATCH", "servers/1", `{"country":"XX"}`}, {"PATCH", "servers/1", `{}`}, {"POST", "groups", `{"position":false}`}, {"GET", "servers?status=invalid", ""}, {"GET", "servers?page=0", ""}, {"GET", "servers?limit=201", ""}, {"GET", "servers?tag=BAD", ""}, {"GET", "servers?country=ZZ", ""}, {"GET", "servers?group_id=01", ""}, {"GET", "servers?q=a&q=b", ""}, {"GET", "servers?typo=x", ""}} {
		call(x.m, x.path, x.body, "owner", 400)
	}
	denied := call("DELETE", "servers/1", `{"mode":"forget","confirm_name":"Renamed"}`, "stale", 403)
	if !strings.Contains(denied.Body.String(), "step_up_required") {
		t.Fatal("forget needs fresh session confirmation")
	}
	call("DELETE", "servers/1", `{"mode":"cleanup","confirm_name":"Renamed"}`, "owner", 400)
	call("DELETE", "servers/1", `{"mode":"forget"}`, "owner", 400)
	for _, p := range []string{"servers/1/check", "servers/1/bootstrap", "servers/1/rotate-key"} {
		call("POST", p, "{}", "owner", 404)
	}
	// The catalog now supports one explicitly requested, allowlisted host-key
	// inspection. Default-deny must preserve the original offline safety.
	selected := selectedHostKeyCard(t, f, 1)
	t.Run("BUG-46: the new route does not permit a default-policy connection", func(t *testing.T) {
		r := f.call("POST", "servers/hostkey-scan", selected, "owner")
		if r.Code != 403 || !strings.Contains(r.Body.String(), "outbound_denied") {
			t.Fatal("default policy allowed a key inspection")
		}
		r = f.call("POST", "servers/hostkey-scan", `{"host":"127.0.0.1","port":22}`, "owner")
		if r.Code != 400 {
			t.Fatal("arbitrary address input was accepted")
		}
	})
	call("DELETE", "servers/1", `{"mode":"forget","confirm_name":"renamed"}`, "owner", 400)
	call("DELETE", "servers/1", `{"mode":"forget","confirm_name":"Renamed"}`, "owner", 204)
	call("GET", "servers/1", "", "owner", 404)
	call("POST", "servers/hostkey-scan", "{}", "owner", 400)
	call("POST", "servers/hostkey-scan", selected, "owner", 404)
	parsed, n, e := f.db.ListAudit(t.Context(), audit.Filter{Server: 1}, store.Page{Limit: 100})
	if e != nil || n < 3 {
		t.Fatal("no server-targeted audit", n, e)
	}
	seen := map[string]bool{}
	for _, r := range parsed {
		if r.Result == "ok" {
			if r.EntityType != "server" || r.EntityID != 1 || r.ActorType != "user" {
				t.Fatal("untrusted audit target")
			}
			seen[r.Action] = true
		}
	}
	for _, action := range []string{"server.create", "server.update", "server.forget"} {
		if !seen[action] {
			t.Fatal("missing mutation audit", action)
		}
	}
	chain, e := f.db.VerifyAuditChain(t.Context())
	if e != nil || !chain.OK {
		t.Fatal("broken audit", e)
	}
	all, _, e := f.db.ListAudit(t.Context(), audit.Filter{}, store.Page{Limit: 200})
	if e != nil {
		t.Fatal(e)
	}
	allBytes, e := json.Marshal(all)
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{"catalog-fixture-note", "fixture-denied", "2001:db8::8"} {
		if bytes.Contains(allBytes, []byte(v)) || strings.Contains(f.logs.String(), v) {
			t.Fatal("metadata appeared in audit or logs")
		}
	}
}
func TestS4_11MaintenanceHTTPRoleAndWindow(t *testing.T) {
	f := catalogHTTP(t)
	if w := f.call("POST", "servers", `{"name":"App","host":"app.invalid","port":22}`, "owner"); w.Code != 201 {
		t.Fatal(w.Code)
	}
	for _, v := range []struct {
		body, role string
		code       int
	}{{`{"until":null}`, "observer", 403}, {`{}`, "operator", 400}, {`{"until":false}`, "operator", 400}, {`{"until":"yesterday"}`, "operator", 400}, {fmt.Sprintf(`{"until":%q}`, time.Now().Add(31*24*time.Hour).UTC().Format(time.RFC3339)), "owner", 400}, {fmt.Sprintf(`{"until":%q}`, time.Now().Add(12*time.Hour).UTC().Format(time.RFC3339)), "operator", 200}, {`{"until":null}`, "operator", 200}} {
		w := f.call("PUT", "servers/1/maintenance", v.body, v.role)
		if w.Code != v.code {
			t.Fatal("maintenance status", w.Code, v.code)
		}
	}
	r, n, e := f.db.ListAudit(t.Context(), audit.Filter{Action: "server.maintenance", Result: "ok", Server: 1}, store.Page{Limit: 10})
	if e != nil || n != 2 || r[0].ActorName != "operator" {
		t.Fatal("missing audit for authorized maintenance", n, e)
	}
}
