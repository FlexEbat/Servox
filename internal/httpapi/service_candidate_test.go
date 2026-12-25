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

func TestServiceCandidateHTTPDefaultDenyLifecycle(t *testing.T) {
	f := catalogHTTP(t)
	r := f.call("POST", "servers", `{"name":"Candidate fixture","host":"127.0.0.1","port":2222}`, "owner")
	var card store.InventoryServer
	if r.Code != 201 || json.Unmarshal(r.Body.Bytes(), &card) != nil {
		t.Fatal("fixture card")
	}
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
	var draft store.ServiceKeyDraft
	r = f.call("GET", path, "", "owner")
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &draft) != nil {
		t.Fatal("fixture projection")
	}
	r = f.call("POST", path, `{"endpoint_revision":"`+draft.EndpointRevision+`","confirm_name":"Candidate fixture"}`, "owner")
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &draft) != nil {
		t.Fatal("fixture issue")
	}
	cpath := path + "/candidate"
	type view struct {
		State              string
		PublicKey          string `json:"public_key"`
		Fingerprint        string
		EndpointRevision   string `json:"endpoint_revision"`
		CurrentFingerprint string `json:"current_fingerprint"`
		ProofAvailable     bool   `json:"proof_available"`
		PromoteAvailable   bool   `json:"promote_available"`
	}
	var candidate view
	read := func(method, path, body, cookie string, want int) {
		t.Helper()
		w := f.call(method, path, body, cookie)
		if w.Code != want {
			t.Fatalf("%s %s expected %d got %d", method, path, want, w.Code)
		}
		if want == 200 && json.Unmarshal(w.Body.Bytes(), &candidate) != nil {
			t.Fatal("bad candidate projection")
		}
	}
	read("GET", cpath, "", "owner", 200)
	if candidate.State != "absent" || candidate.CurrentFingerprint != draft.Fingerprint || candidate.EndpointRevision != draft.EndpointRevision {
		t.Fatal("missing current identity")
	}
	body := func(include bool) string {
		b := `{"endpoint_revision":"` + candidate.EndpointRevision + `","confirm_name":"Candidate fixture","current_fingerprint":"` + candidate.CurrentFingerprint + `"`
		if include {
			b += `,"candidate_fingerprint":"` + candidate.Fingerprint + `"`
		}
		return b + "}"
	}
	for _, cookie := range []string{"operator", "observer", "stale"} {
		read("GET", cpath, "", cookie, 403)
		read("POST", cpath, body(false), cookie, 403)
	}
	read("GET", cpath, "", "", 401)
	read("POST", cpath, `{}`, "owner", 400)
	read("POST", cpath, strings.TrimSuffix(body(false), "}")+`,"username":"root"}`, "owner", 400)
	read("POST", cpath, body(false), "owner", 200)
	if candidate.State != "local_only" || candidate.Fingerprint == draft.Fingerprint || candidate.EndpointRevision == draft.EndpointRevision || candidate.PublicKey == "" || candidate.ProofAvailable || candidate.PromoteAvailable {
		t.Fatal("candidate not independently staged")
	}
	read("POST", cpath, body(false), "owner", 409)
	read("POST", cpath+"/verify", body(true), "owner", 403)
	read("POST", cpath+"/promote", body(true), "owner", 403)
	r = f.call("DELETE", path, `{"endpoint_revision":"`+candidate.EndpointRevision+`","confirm_name":"Candidate fixture","expected_fingerprint":"`+draft.Fingerprint+`"}`, "owner")
	if r.Code != 409 {
		t.Fatal("current discard did not refuse pending candidate", r.Code)
	}
	r = f.call("GET", path, "", "owner")
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &draft) != nil || draft.Fingerprint != candidate.CurrentFingerprint {
		t.Fatal("current changed before promotion")
	}
	read("DELETE", cpath, body(true), "owner", 200)
	if candidate.State != "absent" || candidate.CurrentFingerprint != draft.Fingerprint {
		t.Fatal("discard changed current")
	}
	req := httptest.NewRequest("GET", "http://panel.invalid/api/v1/"+cpath, nil)
	req.Header.Set("Cookie", "servox_session=catalog-fixture-owner")
	req.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatal("insecure candidate read", w.Code)
	}
}

func TestServiceCandidatePhysicalIngressBound(t *testing.T) {
	for _, limit := range []int64{1024, 1 << 20} {
		f := catalogHTTPWithLimit(t, limit)
		for _, path := range []string{"candidate", "candidate/verify", "candidate/promote"} {
			for _, chunked := range []bool{false, true} {
				probe := &accessIngressProbe{remaining: strings.Repeat("x", 8192)}
				req := httptest.NewRequest("POST", "https://panel.invalid/api/v1/servers/1/service-key/"+path, nil)
				req.Body = probe
				req.ContentLength = int64(len(probe.remaining))
				req.Header.Set("Origin", "https://panel.invalid")
				req.Header.Set("X-Servox-Request", "1")
				req.Header.Set("Cookie", "__Host-servox_session=catalog-fixture-owner")
				expected := 0
				if chunked {
					req.ContentLength = -1
					expected = int(min(limit, int64(maxServiceProofBody))) + 1
				}
				w := httptest.NewRecorder()
				f.handler.ServeHTTP(w, req)
				if w.Code != 413 || probe.count != expected || !probe.closed {
					t.Fatal("candidate ingress limit", path, limit, chunked, w.Code, probe.count)
				}
			}
		}
	}
}
