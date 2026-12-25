package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"servox/internal/auth"
	"servox/internal/store"
	"servox/internal/validate"
)

const serverFields = "name host port group_id country description tags"

var inventoryRoutes = []route{
	{"GET", "groups", "groups.list", "", ""}, {"POST", "groups", "groups.create", "name position", "group.create"}, {"PATCH", "groups/{id}", "groups.patch", "name position", "group.update"}, {"DELETE", "groups/{id}", "groups.delete", "", "group.delete"},
	{"GET", "tags", "tags.list", "", ""},
	{"GET", "servers", "servers.list", "", ""}, {"POST", "servers", "servers.create", serverFields, "server.create"}, {"GET", "servers/{id}", "servers.get", "", ""}, {"PATCH", "servers/{id}", "servers.patch", serverFields, "server.update"}, {"DELETE", "servers/{id}", "servers.forget", "mode confirm_name", "server.forget"},
	{"PUT", "servers/{id}/maintenance", "servers.maintenance", "until", "server.maintenance"},
	{"PUT", "servers/maintenance", "servers.maintenance.bulk", "targets until", "server.maintenance_bulk"},
	{"POST", "servers/hostkey-scan", "servers.hostkey", "server_id endpoint_revision", "server.hostkey_check"},
	{"POST", "servers/{id}/hostkey/accept", "servers.hostkey.accept", "endpoint_revision fingerprint key_type previous_fingerprint previous_key_type", "server.hostkey_accept"},
	{"GET", "servers/{id}/service-key", "servers.service-key.get", "", ""},
	{"POST", "servers/{id}/service-key", "servers.service-key.issue", "endpoint_revision confirm_name", "server.service_key_issue"},
	{"DELETE", "servers/{id}/service-key", "servers.service-key.discard", "endpoint_revision confirm_name expected_fingerprint", "server.service_key_discard"},
	{"POST", "servers/{id}/service-key/verify", "servers.service-key.verify", "endpoint_revision confirm_name expected_fingerprint", "server.service_key_verify"},
	{"GET", "servers/{id}/service-key/candidate", "servers.service-key.candidate_get", "", ""},
	{"POST", "servers/{id}/service-key/candidate", "servers.service-key.candidate_issue", "endpoint_revision confirm_name current_fingerprint", "server.service_key_candidate_issue"},
	{"DELETE", "servers/{id}/service-key/candidate", "servers.service-key.candidate_discard", "endpoint_revision confirm_name current_fingerprint candidate_fingerprint", "server.service_key_candidate_discard"},
	{"POST", "servers/{id}/service-key/candidate/verify", "servers.service-key.candidate_verify", "endpoint_revision confirm_name current_fingerprint candidate_fingerprint", "server.service_key_candidate_verify"},
	{"POST", "servers/{id}/service-key/candidate/promote", "servers.service-key.candidate_promote", "endpoint_revision confirm_name current_fingerprint candidate_fingerprint", "server.service_key_candidate_promote"},
	{"POST", "servers/{id}/verify-access", "servers.access.verify", "endpoint_revision username method password private_key passphrase", "server.access_verify"},
	{"POST", "servers/{id}/facts/inspect", "servers.facts.inspect", "endpoint_revision username method password private_key passphrase", "server.facts_inspect"},
}

func readInventory(r *http.Request, rt route, id string) (auth.Input, error) {
	in := auth.Input{ID: id, Page: store.Page{Limit: 20}}
	q, e := url.ParseQuery(r.URL.RawQuery)
	if e != nil {
		return in, badField("")
	}
	for key, vals := range q {
		switch key {
		case "group_id", "country", "tag", "status", "q", "page", "limit":
		default:
			return in, badField("")
		}
		if rt.op != "servers.list" || len(vals) != 1 {
			return in, badField(key)
		}
	}
	if rt.op == "servers.list" {
		f := store.InventoryFilter{Country: q.Get("country"), Tag: q.Get("tag"), Status: q.Get("status")}
		if raw := q.Get("group_id"); raw != "" {
			gid, ok := validate.ParseID(raw)
			if !ok {
				return in, &auth.Fault{Status: 400, Code: "group_id_invalid", Field: "group_id"}
			}
			f.GroupID = gid
		}
		if !validate.Country(f.Country) {
			return in, &auth.Fault{Status: 400, Code: "country_invalid", Field: "country"}
		}
		if f.Tag != "" {
			if _, c := validate.Tag(f.Tag); c != "" {
				return in, &auth.Fault{Status: 400, Code: string(c), Field: "tag"}
			}
		}
		switch f.Status {
		case "", "unknown", "online", "offline", "provisioning", "error", "host_key_mismatch", "auth_failed":
		default:
			return in, badField("status")
		}
		term, c := validate.Text(q.Get("q"), validate.TextRule{Field: "q", Name: true, Max: 253})
		if c != "" || term != validate.SafeDisplay(term) || strings.ContainsAny(term, "\n\t") {
			return in, badField("q")
		}
		f.Query = term
		p := 1
		for _, v := range []struct {
			k   string
			dst *int
			max int
		}{{"limit", &in.Page.Limit, 200}, {"page", &p, 10_000_000}} {
			if s := q.Get(v.k); s != "" {
				n, e := strconv.Atoi(s)
				if e != nil || n < 1 || n > v.max {
					return in, &auth.Fault{Status: 400, Code: v.k + "_out_of_range", Field: v.k}
				}
				*v.dst = n
			}
		}
		in.Page.Offset = (p - 1) * in.Page.Limit
		in.InventoryFilter = f
	}
	in.Identity, e = objectInput(r.Body, rt.fields)
	// A JSON decoder can replace malformed UTF-8 within an otherwise valid
	// string. Reject those original bytes before they can become a different name.
	for field, raw := range in.Identity {
		if !utf8.Valid(raw) {
			return in, badField(field)
		}
	}
	if e == nil && rt.op == "servers.maintenance.bulk" {
		in.MaintenanceTargets, e = readMaintenanceTargets(in.Identity["targets"])
	}
	if e == nil && strings.HasSuffix(rt.op, ".patch") && len(in.Identity) == 0 {
		return in, badField("")
	}
	return in, e
}

// The same closed-object parser enforces exact nested keys and duplicate
// rejection before the second authorization transaction. No arbitrary ids
// or raw fields are included in audit records.
func readMaintenanceTargets(raw json.RawMessage) ([]store.MaintenanceTarget, error) {
	var entries []json.RawMessage
	if json.Unmarshal(raw, &entries) != nil || len(entries) == 0 || len(entries) > store.InventoryMaintenanceBatchMax {
		return nil, badField("targets")
	}
	out := make([]store.MaintenanceTarget, 0, len(entries))
	seen := make(map[int64]bool, len(entries))
	for _, entry := range entries {
		fields, e := objectInput(bytes.NewReader(entry), "server_id endpoint_revision")
		if e != nil || len(fields) != 2 {
			return nil, badField("targets")
		}
		var rawID, revision string
		if json.Unmarshal(fields["server_id"], &rawID) != nil || json.Unmarshal(fields["endpoint_revision"], &revision) != nil {
			return nil, badField("targets")
		}
		id, ok := validate.ParseID(rawID)
		if !ok || seen[id] || !validate.EndpointRevision(revision) {
			return nil, badField("targets")
		}
		seen[id] = true
		out = append(out, store.MaintenanceTarget{ID: id, Revision: revision})
	}
	return out, nil
}

const maxBulkMaintenanceBody = 4096
const maxAccessBody = 32 * 1024
const maxServiceProofBody = 2048

func credentialOperation(op string) bool {
	return op == "servers.access.verify" || op == "servers.facts.inspect"
}

// The middleware enforces min(global, maxAccessBody) at ingress. This path
// runs only after transport/session authorization, and reads directly into a
// single bounded owned buffer. The full allocation, including any overflow
// byte or partial read, is wiped on every outcome. No growing ReadAll copies.
func readAccessInput(r *http.Request, rt route, id string) (auth.Input, error) {
	in := auth.Input{ID: id}
	if r.URL.RawQuery != "" {
		return in, badField("")
	}
	raw := make([]byte, maxAccessBody+1)
	defer clear(raw)
	n := 0
	if r.Body == nil {
		return in, badField("")
	}
	for n < len(raw) {
		count, e := r.Body.Read(raw[n:])
		n += count
		if e == io.EOF {
			break
		}
		if e != nil {
			return in, parseError(e)
		}
		if count == 0 {
			return in, badField("")
		}
	}
	if n > maxAccessBody {
		return in, &auth.Fault{Status: 413, Code: "body_too_large"}
	}
	if !utf8.Valid(raw[:n]) {
		return in, badField("")
	}
	var e error
	in.Identity, e = objectInput(bytes.NewReader(raw[:n]), rt.fields)
	return in, e
}
