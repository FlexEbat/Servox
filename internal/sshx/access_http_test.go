package sshx_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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

	"golang.org/x/crypto/ssh"
)

// Exercise the actual API handler, real SQLite and one real signed exchange
// against exclusively generated loopback fixtures, without mocks of SSH.
func TestVerifiedAccessActualPanelHandler(t *testing.T) {
	for _, mode := range []string{"pin", "access", "facts", "wrong pin", "wrong password", "transport interruption", "key list", "nonpreferred pin"} {
		t.Run(mode, func(t *testing.T) {
			l, e := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal("synthetic loopback fixture")
			}
			defer func() { _ = l.Close() }()
			target := netip.MustParseAddrPort(l.Addr().String())
			_, priv, e := ed25519.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal("fixture key")
			}
			defer clear(priv)
			key, e := ssh.NewSignerFromKey(priv)
			if e != nil {
				t.Fatal("fixture signer")
			}
			fingerprint := ssh.FingerprintSHA256(key.PublicKey())
			ecPrivate, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if e != nil {
				t.Fatal("fixture EC key")
			}
			ec, e := ssh.NewSignerFromKey(ecPrivate)
			if e != nil {
				t.Fatal("fixture EC signer")
			}
			ecFingerprint := ssh.FingerprintSHA256(ec.PublicKey())
			if mode == "nonpreferred pin" || mode == "key list" {
				fingerprint = ecFingerprint
			}
			const canary = "synthetic-handler-only-credential"
			var passwordCalls, channels atomic.Int32
			var closePeer func()
			server := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
				passwordCalls.Add(1)
				if mode == "transport interruption" {
					closePeer()
				}
				if (mode == "access" || mode == "facts") && m.User() == "fixture" && string(p) == canary {
					return nil, nil
				}
				return nil, errors.New("synthetic peer secret error")
			}}
			server.AddHostKey(key)
			server.AddHostKey(ec)
			if mode == "key list" {
				server.AuthLogCallback = func(ssh.ConnMetadata, string, error) { passwordCalls.Add(1) }
			}
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				n := 1
				if mode == "key list" {
					n = 5
				}
				for range n {
					raw, e := l.Accept()
					if e != nil {
						return
					}
					func() {
						defer func() { _ = raw.Close() }()
						closePeer = func() { _ = raw.Close() }
						_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
						c, ch, req, e := ssh.NewServerConn(raw, server)
						if e != nil {
							return
						}
						defer func() { _ = c.Close() }()
						go ssh.DiscardRequests(req)
						for channel := range ch {
							channels.Add(1)
							if mode != "facts" || channel.ChannelType() != "session" {
								_ = channel.Reject(ssh.Prohibited, "fixture denies channels")
								continue
							}
							sh, rs, e := channel.Accept()
							if e != nil {
								return
							}
							for msg := range rs {
								var cmd struct{ Command string }
								if msg.Type != "exec" || ssh.Unmarshal(msg.Payload, &cmd) != nil || cmd.Command != `/usr/bin/cat /etc/os-release && /usr/bin/printf '\n--servox-facts-v1--\n' && /usr/bin/uname -r && /usr/bin/uname -m` {
									_ = msg.Reply(false, nil)
									break
								}
								_ = msg.Reply(true, nil)
								_, _ = sh.Write([]byte("PRETTY_NAME=synthetic peer secret error\nID=debian\nVERSION_ID=12\n\n--servox-facts-v1--\n6.1.0-42-amd64\nx86_64\n"))
								_, _ = sh.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
								break
							}
							_ = sh.Close()
						}
					}()
				}
			}()
			dir := filepath.Join(t.TempDir(), "state")
			db, e := store.Open(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer func() {
				if e := db.Close(); e != nil {
					t.Error(e)
				}
			}()
			master := secrets.New(make([]byte, 32))
			defer master.Wipe()
			svc := auth.New(db, master)
			if mode == "facts" {
				svc.ConfigureHostKeys([]netip.AddrPort{target}, target)
			} else {
				svc.ConfigureHostKeys([]netip.AddrPort{target})
			}
			const session = "synthetic-panel-session"
			digest := sha256.Sum256([]byte(session))
			now := time.Now()
			var card store.InventoryDetail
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
				v, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "Loopback", Host: "127.0.0.1", Port: int(target.Port())}, nil, now)
				if e != nil {
					return e
				}
				card, e = tx.InventoryDetail(v.ID)
				if e != nil {
					return e
				}
				if mode != "pin" && mode != "nonpreferred pin" {
					pin := fingerprint
					if mode == "wrong pin" {
						pin = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
					}
					kind := "ssh-ed25519"
					if mode == "key list" {
						kind = "ecdsa-sha2-nistp256"
					}
					if e = tx.AcceptHostKeyPin(v.ID, card.EndpointRevision, store.HostKeyPin{}, store.HostKeyPin{Fingerprint: pin, KeyType: kind}, now); e != nil {
						return e
					}
					card, e = tx.InventoryDetail(v.ID)
				}
				return e
			})
			if e != nil {
				t.Fatal(e)
			}
			path := "/api/v1/servers/" + strconv.FormatInt(card.ID, 10)
			body := ""
			switch mode {
			case "key list":
				path = "/api/v1/servers/hostkey-scan"
				body = `{"server_id":"` + strconv.FormatInt(card.ID, 10) + `","endpoint_revision":"` + card.EndpointRevision + `"}`
			case "pin", "nonpreferred pin":
				path += "/hostkey/accept"
				kind := "ssh-ed25519"
				if mode == "nonpreferred pin" {
					kind = "ecdsa-sha2-nistp256"
				}
				body = `{"endpoint_revision":"` + card.EndpointRevision + `","fingerprint":"` + fingerprint + `","key_type":"` + kind + `","previous_fingerprint":"","previous_key_type":""}`
			default:
				if mode == "facts" {
					path += "/facts/inspect"
				} else {
					path += "/verify-access"
				}
				body = `{"endpoint_revision":"` + card.EndpointRevision + `","username":"fixture","method":"password","password":"` + canary + `"}`
			}
			r := httptest.NewRequest("POST", "https://panel.invalid"+path, strings.NewReader(body))
			r.Header.Set("X-Servox-Request", "1")
			r.Header.Set("Origin", "https://panel.invalid")
			r.Header.Set("Cookie", "__Host-servox_session="+session)
			logs := new(bytes.Buffer)
			h := httpapi.New(httpapi.Options{Auth: svc, MaxBodyBytes: 32768, Log: slog.New(slog.NewJSONHandler(logs, nil))})
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			want := 200
			switch mode {
			case "wrong pin":
				want = 409
			case "wrong password", "transport interruption":
				want = 502
			}
			if w.Code != want {
				t.Fatalf("expected fixed status %d, got %d", want, w.Code)
			}
			if mode == "key list" {
				var result struct {
					Fingerprint, KeyType string
					Keys                 []struct {
						Fingerprint string `json:"fingerprint"`
						KeyType     string `json:"key_type"`
					} `json:"keys"`
				}
				if e = json.Unmarshal(w.Body.Bytes(), &result); e != nil || len(result.Keys) != 2 || result.Fingerprint != ssh.FingerprintSHA256(key.PublicKey()) || result.Keys[0].KeyType != "ssh-ed25519" || result.Keys[1].KeyType != "ecdsa-sha2-nistp256" || result.Keys[1].Fingerprint != ecFingerprint {
					t.Fatal("actual handler incomplete signed list")
				}
			}
			if mode == "access" && !strings.Contains(w.Body.String(), `"verified":true`) {
				t.Fatal("missing point-in-time proof")
			}
			select {
			case <-ended:
			case <-time.After(5 * time.Second):
				t.Fatal("synthetic connection did not close")
			}
			wantChannels := int32(0)
			if mode == "facts" {
				wantChannels = 1
			}
			if channels.Load() != wantChannels {
				t.Fatal("unexpected SSH channel")
			}
			attempts := int32(0)
			if mode == "access" || mode == "wrong password" || mode == "transport interruption" || mode == "facts" {
				attempts = 1
			}
			if passwordCalls.Load() != attempts {
				t.Fatal("credentials crossed unverified key boundary")
			}
			events, _, e := db.ListAudit(t.Context(), audit.Filter{}, store.Page{Limit: 100})
			if e != nil {
				t.Fatal(e)
			}
			if mode == "access" || mode == "wrong password" || mode == "transport interruption" {
				var terminal int
				for _, item := range events {
					if item.Action == "server.access_verify" {
						terminal++
						if item.EntityID != card.ID || item.ServerID != card.ID || (want == 502 && (item.Result != "error" || item.Details.Status != 502)) || (want == 200 && item.Result != "ok") {
							t.Fatal("terminal audit was not fixed and bound to the committed card")
						}
					}
				}
				if terminal != 1 {
					t.Fatal("expected exactly one committed terminal audit", terminal)
				}
				read := httptest.NewRequest("GET", "https://panel.invalid/api/v1/servers/"+strconv.FormatInt(card.ID, 10), nil)
				read.Header.Set("X-Servox-Request", "1")
				read.Header.Set("Cookie", "__Host-servox_session="+session)
				reply := httptest.NewRecorder()
				h.ServeHTTP(reply, read)
				var detail store.InventoryDetail
				expected := "unconfirmed"
				if mode == "access" {
					expected = "verified"
				}
				if reply.Code != 200 || json.Unmarshal(reply.Body.Bytes(), &detail) != nil || detail.Status != "unknown" || detail.LastAccessCheck.State != expected || detail.LastAccessCheck.At == "" || bytes.Contains(reply.Body.Bytes(), []byte(canary)) {
					t.Fatal("detail HTTP route misreported stored access history")
				}
			}
			if mode == "facts" {
				var result store.FactsResult
				if json.Unmarshal(w.Body.Bytes(), &result) != nil || result.RecordedFacts.OSID != "debian" || result.RecordedFacts.Arch != "x86_64" || result.At == "" {
					t.Fatal("missing exact structured facts")
				}
				read := httptest.NewRequest("GET", "https://panel.invalid/api/v1/servers/"+strconv.FormatInt(card.ID, 10), nil)
				read.Header.Set("X-Servox-Request", "1")
				read.Header.Set("Cookie", "__Host-servox_session="+session)
				reply := httptest.NewRecorder()
				h.ServeHTTP(reply, read)
				var d store.InventoryDetail
				if reply.Code != 200 || json.Unmarshal(reply.Body.Bytes(), &d) != nil || !d.FactsAvailable || d.RecordedFacts != result.RecordedFacts || d.RecordedFactsAt != result.At || d.EndpointRevision == card.EndpointRevision || d.Status != "unknown" || !d.InventoryOnly {
					t.Fatal("facts detail not authoritative")
				}
				n := 0
				for _, event := range events {
					if event.Action == "server.facts_inspect" {
						n++
						if event.ServerID != card.ID || event.EntityID != card.ID || event.Result != "ok" {
							t.Fatal("unbound facts audit")
						}
					}
				}
				if n != 1 {
					t.Fatal("missing terminal facts audit")
				}
			}
			encoded, e := json.Marshal(events)
			if e != nil {
				t.Fatal(e)
			}
			for _, data := range [][]byte{w.Body.Bytes(), logs.Bytes(), encoded} {
				if bytes.Contains(data, []byte(canary)) || bytes.Contains(data, []byte("synthetic peer secret error")) {
					t.Fatal("credential/peer text exposed")
				}
			}
			for _, name := range []string{"main.db", "main.db-wal", "metrics.db", "metrics.db-wal"} {
				data, e := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- fixed filenames in this test's private synthetic directory.
				if errors.Is(e, os.ErrNotExist) {
					continue
				}
				if e != nil {
					t.Fatal(e)
				}
				if bytes.Contains(data, []byte(canary)) || bytes.Contains(data, []byte("synthetic peer secret error")) {
					t.Fatal("credential/peer text persisted")
				}
			}
			e = db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
				got, e := tx.InventoryDetail(card.ID)
				if e != nil {
					return e
				}
				if mode == "wrong pin" {
					if got.Status != "host_key_mismatch" || got.HostKey.Fingerprint != card.HostKey.Fingerprint {
						t.Fatal("pin overwritten")
					}
				} else if got.Status != "unknown" || got.HostKey.Fingerprint != fingerprint {
					t.Fatal("incorrect local trust state")
				}
				switch mode {
				case "access":
					if got.LastAccessCheck.State != "verified" || got.LastAccessCheck.At == "" {
						t.Fatal("verified point-in-time observation missing")
					}
				case "wrong password", "transport interruption":
					if got.LastAccessCheck.State != "unconfirmed" || got.LastAccessCheck.At == "" || got.Status != "unknown" {
						t.Fatal("ambiguous failure mislabeled as confirmed refusal or availability")
					}
				default:
					if got.LastAccessCheck != (store.AccessObservation{}) {
						t.Fatal("non-authentication operation published access history")
					}
				}
				return nil
			})
			if e != nil {
				t.Fatal(e)
			}
		})
	}
}
