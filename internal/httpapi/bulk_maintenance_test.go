package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"servox/internal/audit"
	"servox/internal/store"
	"strings"
	"testing"
	"time"
)

func TestInventoryBulkMaintenanceHTTPAtomicRolesAndRevision(t *testing.T) {
	f := catalogHTTP(t)
	const path = "servers/maintenance"
	call := func(method, path, body, who string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := f.call(method, path, body, who)
		if w.Code != want {
			t.Fatalf("%s %s: got %d want %d", method, path, w.Code, want)
		}
		return w
	}
	for i := 1; i <= 2; i++ {
		call("POST", "servers", fmt.Sprintf(`{"name":"Fixture %d","host":"127.0.0.1","port":222%d}`, i, i), "owner", 201)
	}
	detail := func(id int) store.InventoryDetail {
		t.Helper()
		var v store.InventoryDetail
		if e := json.Unmarshal(call("GET", fmt.Sprintf("servers/%d", id), "", "operator", 200).Body.Bytes(), &v); e != nil {
			t.Fatal(e)
		}
		return v
	}
	target := func(v store.InventoryDetail) string {
		return fmt.Sprintf(`{"server_id":"%d","endpoint_revision":"%s"}`, v.ID, v.EndpointRevision)
	}
	body := func(a, b store.InventoryDetail, until string) string {
		return `{"targets":[` + target(a) + "," + target(b) + `],"until":` + until + `}`
	}
	a, b := detail(1), detail(2)
	for _, who := range []string{"", "observer"} {
		want := 401
		if who == "observer" {
			want = 403
		}
		call("PUT", path, "[", who, want)
	}
	// The static bulk route retains the same cookie/Origin/CSRF policy as a
	// single maintenance change. Neither token nor untrusted origin may write.
	tok := call("POST", "tokens", `{"name":"bulk fixture","role":"admin","ip_allowlist":[]}`, "owner", 201)
	var bearer struct{ Token string }
	if json.Unmarshal(tok.Body.Bytes(), &bearer) != nil || bearer.Token == "" {
		t.Fatal("missing synthetic token")
	}
	call("PUT", path, body(a, b, "null"), "Bearer "+bearer.Token, 403)
	for _, origin := range []string{"", "https://foreign.invalid"} {
		req := httptest.NewRequest("PUT", "https://panel.invalid/api/v1/"+path, strings.NewReader(body(a, b, "null")))
		req.Header.Set("Cookie", "__Host-servox_session=catalog-fixture-operator")
		if origin != "" {
			req.Header.Set("Origin", origin)
			req.Header.Set("X-Servox-Request", "1")
		}
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, req)
		if w.Code != 403 {
			t.Fatalf("missing CSRF or foreign origin accepted: %d", w.Code)
		}
	}
	stamp := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	set := body(a, b, fmt.Sprintf("%q", stamp))
	for _, invalid := range []string{
		`{}`, `{"targets":null,"until":null}`, `{"targets":[],"until":null}`,
		`{"targets":"not-an-array","until":null}`,
		`{"targets":[{"server_id":"1","endpoint_revision":9}],"until":null}`,
		`{"targets":[` + target(a) + `]}`,

		`{"targets":[null],"until":null}`, `{"targets":[{}],"until":null}`,
		`{"targets":[{"server_id":1,"endpoint_revision":"` + a.EndpointRevision + `"}],"until":null}`,
		`{"targets":[{"server_id":"01","endpoint_revision":"` + a.EndpointRevision + `"}],"until":null}`,
		`{"targets":[{"server_id":"1","endpoint_revision":"bad"}],"until":null}`,
		`{"targets":[{"server_id":"1","server_id":"1","endpoint_revision":"` + a.EndpointRevision + `"}],"until":null}`,
		`{"targets":[{"server_id":"1","endpoint_revision":"` + a.EndpointRevision + `","name":"wrong"}],"until":null}`,
		`{"targets":[` + target(a) + "," + target(a) + `],"until":null}`,
		`{"targets":[` + target(a) + `],"until":null,"extra":true}`,
		`{"targets":[` + target(a) + `],"until":null,"until":null}`,
		`{"targets":[` + target(a) + `],"until":false}`,
		`{"targets":[` + target(a) + `],"until":"yesterday"}`,
		`{"targets":[` + target(a) + `],"until":"` + time.Now().UTC().Add(31*24*time.Hour).Format(time.RFC3339) + `"}`,
	} {
		call("PUT", path, invalid, "operator", 400)
	}
	tooMany := make([]string, 21)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf(`{"server_id":"%d","endpoint_revision":"%s"}`, i+1, a.EndpointRevision)
	}
	call("PUT", path, `{"targets":[`+strings.Join(tooMany, ",")+`],"until":null}`, "operator", 400)
	// All selected targets must still refer to the current local snapshot.
	call("PATCH", "servers/2", `{"name":"Changed fixture"}`, "owner", 200)
	call("PUT", path, set, "operator", 409)
	if got := detail(1); got.MaintenanceUntil != nil || got.EndpointRevision != a.EndpointRevision {
		t.Fatal("stale second target partially updated the first")
	}
	b = detail(2)
	missing := b
	missing.ID = 999
	call("PUT", path, body(a, missing, "null"), "operator", 409)
	if got := detail(1); got.MaintenanceUntil != nil || got.EndpointRevision != a.EndpointRevision {
		t.Fatal("missing second target partially updated the first")
	}
	w := call("PUT", path, body(a, b, fmt.Sprintf("%q", stamp)), "operator", 200)
	var raw struct {
		Items []map[string]json.RawMessage
		Total int
	}
	if e := json.Unmarshal(w.Body.Bytes(), &raw); e != nil || len(raw.Items) != 2 || len(raw.Items[0]) != 11 || len(raw.Items[1]) != 11 || raw.Items[0]["endpoint_revision"] != nil {
		t.Fatal("bulk mutation leaked detail fields", e)
	}
	var list struct {
		Items []store.InventoryServer
		Total int
	}
	if e := json.Unmarshal(w.Body.Bytes(), &list); e != nil || list.Total != 2 || len(list.Items) != 2 || list.Items[0].ID != a.ID || list.Items[1].ID != b.ID {
		t.Fatal("incorrect bulk result shape", e)
	}
	for _, v := range list.Items {
		if v.MaintenanceUntil == nil || *v.MaintenanceUntil != stamp || v.Status != "unknown" || !v.InventoryOnly {
			t.Fatal("wrong local maintenance result")
		}
	}
	newA, newB := detail(1), detail(2)
	if newA.EndpointRevision == a.EndpointRevision || newB.EndpointRevision == b.EndpointRevision {
		t.Fatal("batch did not advance each revision")
	}
	// Stale replay must not clear, even with a valid operator.
	call("PUT", path, body(a, b, "null"), "operator", 409)
	call("PUT", path, body(newA, newB, "null"), "operator", 200)
	if detail(1).MaintenanceUntil != nil || detail(2).MaintenanceUntil != nil {
		t.Fatal("clear did not affect all targets")
	}
	ev, _, e := f.db.ListAudit(t.Context(), audit.Filter{Action: "server.maintenance_bulk", Result: "ok"}, store.Page{Limit: 30})
	if e != nil || len(ev) != 4 {
		t.Fatal("per-card successful audit absent", len(ev), e)
	}
	counts := map[int64]int{}
	for _, r := range ev {
		if r.ServerID != r.EntityID || r.ActorType != "user" || r.ActorName != "operator" || r.EntityType != "server" || r.Details != (audit.Details{}) {
			t.Fatal("unsafe or unbound bulk audit")
		}
		counts[r.ServerID]++
	}
	if counts[1] != 2 || counts[2] != 2 {
		t.Fatal("audit did not cover exact targets")
	}
	encoded, e := json.Marshal(ev)
	if e != nil {
		t.Fatal(e)
	}
	for _, private := range []string{a.Name, b.Name, a.Host, a.EndpointRevision, b.EndpointRevision, stamp} {
		if strings.Contains(string(encoded), private) || strings.Contains(f.logs.String(), private) {
			t.Fatal("bulk audit/log contained catalog payload")
		}
	}

	// A managed card is never silently skipped or changed.
	curA, curB := detail(1), detail(2)
	if e = f.db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error { return tx.SetMeta("inventory.card.2", "legacy") }); e != nil {
		t.Fatal(e)
	}
	call("PUT", path, body(curA, curB, fmt.Sprintf("%q", stamp)), "operator", 409)
	if got := detail(1); got.MaintenanceUntil != nil || got.EndpointRevision != curA.EndpointRevision {
		t.Fatal("managed target produced partial mutation")
	}
	badEvents, _, e := f.db.ListAudit(t.Context(), audit.Filter{Action: "server.maintenance_bulk", Result: "error"}, store.Page{Limit: 200})
	if e != nil || len(badEvents) == 0 {
		t.Fatal("missing fixed failure audit", e)
	}
	for _, r := range badEvents {
		if r.ServerID != 0 || r.EntityID != 0 {
			t.Fatal("failure audit bound speculative target")
		}
	}
}

func TestInventoryBulkMaintenanceBodyBound(t *testing.T) {
	for _, limit := range []int64{1024, 1 << 20} {
		f := catalogHTTPWithLimit(t, limit)
		wantLimit := min(limit, int64(4096))
		for _, chunked := range []bool{false, true} {
			probe := &accessIngressProbe{remaining: strings.Repeat("x", 16384)}
			req := httptest.NewRequest("PUT", "https://panel.invalid/api/v1/servers/maintenance", nil)
			req.Body = probe
			req.ContentLength = int64(len(probe.remaining))
			req.Header.Set("Cookie", "__Host-servox_session=catalog-fixture-operator")
			req.Header.Set("Origin", "https://panel.invalid")
			req.Header.Set("X-Servox-Request", "1")
			if chunked {
				req.ContentLength = -1
			}
			w := httptest.NewRecorder()
			f.handler.ServeHTTP(w, req)
			if w.Code != 413 {
				t.Fatalf("oversized bulk body accepted limit=%d chunked=%v status=%d", limit, chunked, w.Code)
			}
			expectedRead := 0
			if chunked {
				expectedRead = int(wantLimit + 1)
			}
			if probe.count != expectedRead || !probe.closed {
				t.Fatal("physical body read exceeded first ingress cap", probe.count, expectedRead)
			}

		}
	}
	f := catalogHTTPWithLimit(t, 1<<20)
	rows := make([]string, 20)
	for i := range rows {
		rows[i] = fmt.Sprintf(`{"server_id":"%d","endpoint_revision":"%s"}`, int64(999999999999999)-int64(i), strings.Repeat("a", 64))
	}
	w := f.call("PUT", "servers/maintenance", `{"targets":[`+strings.Join(rows, ",")+`],"until":null}`, "operator")
	if w.Code != 409 {
		t.Fatalf("bounded maximum-shape batch did not reach local snapshot validation: %d", w.Code)
	}
}
