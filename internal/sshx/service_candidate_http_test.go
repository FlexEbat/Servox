package sshx_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/ssh"
	"net"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"servox/internal/audit"
	"servox/internal/auth"
	"servox/internal/httpapi"
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/internal/validate"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A real signed one-shot candidate proof through the actual guarded panel
// handler, with two independently sealed keys and a synthetic loopback peer.
func TestServiceCandidateActualPanelHandler(t *testing.T) {
	db, e := store.Open(filepath.Join(t.TempDir(), "state"))
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = db.Close() }()
	master := secrets.New(make([]byte, 32))
	defer master.Wipe()
	svc := auth.New(db, master)
	const session = "synthetic-panel-candidate-session"
	hash := sha256.Sum256([]byte(session))
	now := time.Now()
	listener, e := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = listener.Close() }()
	addr := netip.MustParseAddrPort(listener.Addr().String())
	svc.ConfigureHostKeyCapabilities([]netip.AddrPort{addr}, nil, []netip.AddrPort{addr}, "fixture")
	_, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(priv)
	host, e := ssh.NewSignerFromKey(priv)
	if e != nil {
		t.Fatal(e)
	}
	var card, other store.InventoryServer
	var current store.ServiceKeyDraft
	e = db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
		u, e := tx.CreateUser(store.NewUser{Profile: validate.UserInput{Username: "owner", Locale: "ru", Theme: "system", Timezone: "UTC"}, Role: store.RoleAdmin}, now)
		if e != nil {
			return e
		}
		if e = tx.SetSeed(u.ID, "fixture-marker", true, -1); e != nil {
			return e
		}
		if e = tx.CreateSession(store.Session{ID: hex.EncodeToString(hash[:]), UserID: u.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), StepUpUntil: now.Add(4 * time.Minute)}); e != nil {
			return e
		}
		for _, p := range []struct {
			card *store.InventoryServer
			name string
		}{{&card, "Synthetic A"}, {&other, "Synthetic B"}} {
			v, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: p.name, Host: "127.0.0.1", Port: int(addr.Port())}, nil, now)
			if e != nil {
				return e
			}
			*p.card = v
			d, e := tx.InventoryDetail(v.ID)
			if e != nil {
				return e
			}
			if e = tx.AcceptHostKeyPin(v.ID, d.EndpointRevision, store.HostKeyPin{}, store.HostKeyPin{Fingerprint: ssh.FingerprintSHA256(host.PublicKey()), KeyType: host.PublicKey().Type()}, now); e != nil {
				return e
			}
			d, e = tx.InventoryDetail(v.ID)
			if e != nil {
				return e
			}
			draft, e := tx.IssueServiceKeyDraft(v.ID, d.EndpointRevision, v.Name, master, now)
			if e != nil {
				return e
			}
			if p.card == &card {
				current = draft
			}
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	h := httpapi.New(httpapi.Options{Auth: svc, MaxBodyBytes: 32768})
	call := func(method, path string, body map[string]string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		payload := string(b)
		if body == nil {
			payload = ""
		}
		r := httptest.NewRequest(method, "https://panel.invalid/api/v1/"+path, strings.NewReader(payload))
		r.Header.Set("Origin", "https://panel.invalid")
		r.Header.Set("X-Servox-Request", "1")
		r.Header.Set("Cookie", "__Host-servox_session="+session)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	route := func(id int64) string { return "servers/" + strconv.FormatInt(id, 10) + "/service-key" }
	issue := func(card store.InventoryServer) store.ServiceCandidate {
		t.Helper()
		var v store.ServiceCandidate
		r := call("GET", route(card.ID)+"/candidate", nil)
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &v) != nil {
			t.Fatal("GET candidate", r.Code)
		}
		r = call("POST", route(card.ID)+"/candidate", map[string]string{"endpoint_revision": v.EndpointRevision, "confirm_name": card.Name, "current_fingerprint": v.CurrentFingerprint})
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &v) != nil || v.State != "local_only" {
			t.Fatal("issue candidate", r.Code)
		}
		return v
	}
	candidate, second := issue(card), issue(other)
	if candidate.Fingerprint == second.Fingerprint || candidate.Fingerprint == current.Fingerprint {
		t.Fatal("key reused")
	}
	key, _, _, _, e := ssh.ParseAuthorizedKey([]byte(candidate.PublicKey))
	if e != nil {
		t.Fatal(e)
	}
	var offered, verified, extra atomic.Int32
	server := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		offered.Add(1)
		if m.User() != "fixture" || !bytes.Equal(k.Marshal(), key.Marshal()) {
			extra.Add(1)
			return nil, errors.New("fixture refuses other key")
		}
		return nil, nil
	}, VerifiedPublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey, p *ssh.Permissions, algorithm string) (*ssh.Permissions, error) {
		if m.User() != "fixture" || !bytes.Equal(k.Marshal(), key.Marshal()) || algorithm != ssh.KeyAlgoED25519 {
			extra.Add(1)
			return nil, errors.New("fixture refuses signature")
		}
		verified.Add(1)
		return p, nil
	}}
	server.AddHostKey(host)
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, e := listener.Accept()
		if e != nil {
			return
		}
		defer func() { _ = raw.Close() }()
		_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
		c, ch, req, e := ssh.NewServerConn(raw, server)
		if e != nil {
			return
		}
		defer func() { _ = c.Close() }()
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			for r := range req {
				extra.Add(1)
				_ = r.Reply(false, nil)
			}
		}()
		for c := range ch {
			extra.Add(1)
			_ = c.Reject(ssh.Prohibited, "fixture denies all channels")
		}
		<-ended
	}()
	body := func(fp string) map[string]string {
		return map[string]string{"endpoint_revision": candidate.EndpointRevision, "confirm_name": card.Name, "current_fingerprint": candidate.CurrentFingerprint, "candidate_fingerprint": fp}
	}
	path := route(card.ID) + "/candidate"
	if r := call("POST", path+"/promote", body(candidate.Fingerprint)); r.Code != 409 {
		t.Fatal("unproved promotion", r.Code)
	}
	if r := call("POST", path+"/verify", body(second.Fingerprint)); r.Code != 409 || offered.Load() != 0 {
		t.Fatal("cross-card proof")
	}
	r := call("POST", path+"/verify", body(candidate.Fingerprint))
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &candidate) != nil || !candidate.PromoteAvailable || candidate.LastProof == nil || candidate.LastProof.Outcome != "verified" {
		t.Fatal("real candidate proof", r.Code)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("transport retained")
	}
	if offered.Load() != 1 || verified.Load() != 1 || extra.Load() != 0 {
		t.Fatal("unexpected authentication or channel")
	}
	var before store.ServiceKeyDraft
	r = call("GET", route(card.ID), nil)
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &before) != nil || before.Fingerprint != current.Fingerprint {
		t.Fatal("proof changed current")
	}
	fp, public, created := candidate.Fingerprint, candidate.PublicKey, candidate.CreatedAt
	r = call("POST", path+"/promote", body(fp))
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &candidate) != nil || candidate.State != "absent" || candidate.CurrentFingerprint != fp || candidate.LastProof != nil {
		t.Fatal("promotion", r.Code)
	}
	var after store.ServiceKeyDraft
	r = call("GET", route(card.ID), nil)
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &after) != nil || after.Fingerprint != fp || after.PublicKey != public || after.CreatedAt != created || after.LastProof != nil {
		t.Fatal("wrong promoted identity")
	}
	events, _, e := db.ListAudit(t.Context(), audit.Filter{}, store.Page{Limit: 100})
	if e != nil {
		t.Fatal(e)
	}
	seen := map[string]bool{}
	for _, event := range events {
		if event.ServerID == card.ID && event.EntityID == card.ID && event.Result == "ok" {
			seen[event.Action] = true
		}
	}
	for _, action := range []string{"server.service_key_candidate_issue", "server.service_key_candidate_verify_started", "server.service_key_candidate_verify", "server.service_key_candidate_promote"} {
		if !seen[action] {
			t.Fatal("missing candidate audit", action)
		}
	}
	chain, e := db.VerifyAuditChain(t.Context())
	if e != nil || !chain.OK {
		t.Fatal("audit chain")
	}
	encoded, _ := json.Marshal(events)
	for _, v := range []string{fp, public, current.PublicKey, second.PublicKey} {
		if bytes.Contains(encoded, []byte(v)) {
			t.Fatal("public material in audit")
		}
	}
}
