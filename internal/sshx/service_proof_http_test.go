package sshx_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/ssh"
	"log/slog"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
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

type proofPeer struct {
	listener                          net.Listener
	target                            netip.AddrPort
	host                              ssh.Signer
	card                              store.InventoryServer
	draft                             store.ServiceKeyDraft
	accepted, offers, other, verified atomic.Int32
	seed                              []byte
	done                              chan struct{}
}

// S4.12's two independent server credentials are exercised through the real
// HTTP handler with synthetic TLS requests, real SQLite sealed seeds and real SSH signed userauth. Each
// exclusively synthetic loopback peer accepts only its own public key.
func TestS4_12ServiceProofTwoCardsActualPanelHandler(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	db, e := store.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = db.Close() }()
	master := secrets.New(make([]byte, 32))
	defer master.Wipe()
	svc := auth.New(db, master)
	const session = "synthetic-panel-proof-session"
	digest := sha256.Sum256([]byte(session))
	now := time.Now()
	peers := []*proofPeer{}
	var targets []netip.AddrPort
	for range 2 {
		l, e := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal("synthetic loopback fixture")
		}
		t.Cleanup(func() { _ = l.Close() })
		_, priv, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { clear(priv) })
		key, e := ssh.NewSignerFromKey(priv)
		if e != nil {
			t.Fatal(e)
		}
		p := &proofPeer{listener: l, target: netip.MustParseAddrPort(l.Addr().String()), host: key, done: make(chan struct{})}
		targets = append(targets, p.target)
		peers = append(peers, p)
	}
	svc.ConfigureHostKeyCapabilities(targets, nil, targets, "fixture")
	e = db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
		u, e := tx.CreateUser(store.NewUser{Profile: validate.UserInput{Username: "owner", Locale: "ru", Theme: "system", Timezone: "UTC"}, Role: store.RoleAdmin}, now)
		if e != nil {
			return e
		}
		if e = tx.SetSeed(u.ID, "fixture-marker", true, -1); e != nil {
			return e
		}
		if e = tx.CreateSession(store.Session{ID: hex.EncodeToString(digest[:]), UserID: u.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), StepUpUntil: now.Add(4 * time.Minute)}); e != nil {
			return e
		}
		for j, p := range peers {
			v, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "Loopback " + strconv.Itoa(j), Host: "127.0.0.1", Port: int(p.target.Port())}, nil, now)
			if e != nil {
				return e
			}
			p.card = v
			d, e := tx.InventoryDetail(v.ID)
			if e != nil {
				return e
			}
			if e = tx.AcceptHostKeyPin(v.ID, d.EndpointRevision, store.HostKeyPin{}, store.HostKeyPin{Fingerprint: ssh.FingerprintSHA256(p.host.PublicKey()), KeyType: p.host.PublicKey().Type()}, now); e != nil {
				return e
			}
			d, e = tx.InventoryDetail(v.ID)
			if e != nil {
				return e
			}
			p.draft, e = tx.IssueServiceKeyDraft(v.ID, d.EndpointRevision, v.Name, master, now)
			if e != nil {
				return e
			}
			// Capture only our synthetic canary in this test, then verify the
			// actual proof path never publishes it and wipe the owned copy.
			if e = tx.WithServiceProofSeed(v.ID, p.draft.EndpointRevision, p.draft.Fingerprint, master, func(seed secrets.Secret) error { p.seed = append([]byte(nil), seed.Reveal()...); return nil }); e != nil {
				return e
			}
			t.Cleanup(func() { clear(p.seed) })

		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	if peers[0].draft.Fingerprint == peers[1].draft.Fingerprint {
		t.Fatal("same credential on two cards")
	}
	for _, p := range peers {
		key, _, _, _, e := ssh.ParseAuthorizedKey([]byte(p.draft.PublicKey))
		if e != nil {
			t.Fatal("invalid fixture public key")
		}
		server := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			p.offers.Add(1)
			if m.User() != "fixture" || !bytes.Equal(k.Marshal(), key.Marshal()) {
				p.other.Add(1)
				return nil, errors.New("synthetic peer canary")
			}
			return nil, nil
		}, AuthLogCallback: func(_ ssh.ConnMetadata, method string, _ error) {
			if method != "none" && method != "publickey" {
				p.other.Add(1)
			}
		}}
		server.VerifiedPublicKeyCallback = func(m ssh.ConnMetadata, k ssh.PublicKey, pers *ssh.Permissions, algorithm string) (*ssh.Permissions, error) {
			if m.User() != "fixture" || !bytes.Equal(k.Marshal(), key.Marshal()) || algorithm != ssh.KeyAlgoED25519 {
				p.other.Add(1)
				return nil, errors.New("synthetic peer canary")
			}
			p.verified.Add(1)
			return pers, nil
		}
		server.AddHostKey(p.host)
		go func() {
			defer close(p.done)
			raw, e := p.listener.Accept()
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
			p.accepted.Add(1)
			done := make(chan struct{})
			go func() {
				defer close(done)
				for r := range req {
					p.other.Add(1)
					_ = r.Reply(false, nil)
				}
			}()
			for c := range ch {
				p.other.Add(1)
				_ = c.Reject(ssh.Prohibited, "fixture denies every channel")
			}
			<-done
		}()
	}
	assertNoSeed := func(data []byte) {
		t.Helper()
		for _, p := range peers {
			if bytes.Contains(data, p.seed) || bytes.Contains(data, []byte(hex.EncodeToString(p.seed))) || bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString(p.seed))) {
				t.Fatal("synthetic seed disclosed")
			}
		}
	}
	logs := new(bytes.Buffer)
	h := httpapi.New(httpapi.Options{Auth: svc, MaxBodyBytes: 32768, Log: slog.New(slog.NewJSONHandler(logs, nil))})
	call := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://panel.invalid/api/v1/"+path, strings.NewReader(body))
		r.Header.Set("X-Servox-Request", "1")
		r.Header.Set("Origin", "https://panel.invalid")
		r.Header.Set("Cookie", "__Host-servox_session="+session)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		assertNoSeed(w.Body.Bytes())
		return w
	}
	for j, p := range peers {
		path := "servers/" + strconv.FormatInt(p.card.ID, 10) + "/service-key"
		r := call("GET", path, "")
		var before store.ServiceKeyDraft
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &before) != nil || !before.ProofAvailable || before.LastProof != nil || before.Fingerprint != p.draft.Fingerprint {
			t.Fatal("missing authorized public projection")
		}
		body := func(fp string) string {
			b, _ := json.Marshal(map[string]string{"endpoint_revision": before.EndpointRevision, "confirm_name": p.card.Name, "expected_fingerprint": fp})
			return string(b)
		}
		if r = call("POST", path+"/verify", body(peers[1-j].draft.Fingerprint)); r.Code != 409 || p.offers.Load() != 0 {
			t.Fatal("cross-card digest contacted peer")
		}
		if j > 0 {
			// The production shared cooldown must remain in force across cards.
			if r = call("POST", path+"/verify", body(before.Fingerprint)); r.Code != 429 {
				t.Fatal("global proof cooldown bypassed")
			}
			select {
			case <-time.After(10500 * time.Millisecond):
			case <-t.Context().Done():
				t.Fatal("fixture canceled")
			}
		}
		r = call("POST", path+"/verify", body(before.Fingerprint))
		var result store.ServiceProofObservation
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &result) != nil || result.Outcome != "verified" || result.CheckedAt == "" {
			t.Fatalf("actual signed service proof failed: %d", r.Code)
		}
		select {
		case <-p.done:
		case <-time.After(5 * time.Second):
			t.Fatal("service proof left transport open")
		}
		if p.accepted.Load() != 1 || p.offers.Load() != 1 || p.verified.Load() != 1 || p.other.Load() != 0 {
			t.Fatal("wrong key, duplicate auth, or channel observed")
		}
		r = call("GET", path, "")
		var after store.ServiceKeyDraft
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &after) != nil || after.State != "local_only" || after.LastProof == nil || *after.LastProof != result || after.EndpointRevision == before.EndpointRevision || after.Fingerprint != before.Fingerprint {
			t.Fatal("service proof history not committed")
		}
		r = call("GET", "servers/"+strconv.FormatInt(p.card.ID, 10), "")
		var d store.InventoryDetail
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &d) != nil || !d.InventoryOnly || d.Status != "unknown" {
			t.Fatal("proof activated or marked card online")
		}
		if r = call("POST", path+"/verify", body(before.Fingerprint)); r.Code != 409 {
			t.Fatal("stale proof replay accepted")
		}
	}
	events, _, e := db.ListAudit(t.Context(), audit.Filter{}, store.Page{Limit: 100})
	if e != nil {
		t.Fatal(e)
	}
	seen := map[int64]int{}
	for _, event := range events {
		if event.Action == "server.service_key_verify" && event.Result == "ok" {
			if event.ServerID != event.EntityID {
				t.Fatal("unbound proof audit")
			}
			seen[event.ServerID]++
		}
	}
	verifiedChain, e := db.VerifyAuditChain(t.Context())
	if e != nil || !verifiedChain.OK {
		t.Fatal("proof audit chain invalid")
	}
	encoded, _ := json.Marshal(events)
	assertNoSeed(encoded)
	assertNoSeed(logs.Bytes())
	for _, name := range []string{"main.db", "main.db-wal"} {
		data, e := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- fixed filenames in this synthetic private test directory.
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		assertNoSeed(data)
	}
	for _, p := range peers {
		if seen[p.card.ID] != 1 {
			t.Fatal("missing unique proof audit")
		}
		for _, text := range [][]byte{encoded, logs.Bytes()} {
			if bytes.Contains(text, []byte(p.draft.PublicKey)) || bytes.Contains(text, []byte(p.draft.Fingerprint)) || bytes.Contains(text, []byte("synthetic peer canary")) {
				t.Fatal("key or peer text logged")
			}
		}
	}
}
