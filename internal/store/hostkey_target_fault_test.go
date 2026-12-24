package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"servox/internal/audit"
	"servox/internal/auth"
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/internal/validate"
)

func TestHostKeySecondTargetReadFailureStopsBeforeIO(t *testing.T) {
	const session = "fixture-target-refusal-session"
	const digest = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const keyType = "ssh-ed25519"
	for _, op := range []string{"accept", "verify"} {
		t.Run(op, func(t *testing.T) {
			// Reserve a synthetic loopback port. If the authorization regression
			// ever attempts I/O, it cannot contact any existing server.
			listener, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if e != nil {
				t.Fatal(e)
			}
			defer func() { _ = listener.Close() }()
			endpoint := listener.Addr().(*net.TCPAddr).AddrPort()
			fault := errors.New("fixture second target read failed")
			active, reads := false, 0
			db := store.AuthFaultFixture(t, func(q string) error {
				if active && strings.HasPrefix(q, "SELECT s.name,s.host,s.port,s.created_at,s.updated_at,") {
					reads++
					if reads == 2 {
						return fault
					}
				}
				return nil
			})
			key := secrets.New(make([]byte, 32))
			defer key.Wipe()
			svc := auth.New(db, key)
			svc.ConfigureHostKeys([]netip.AddrPort{endpoint})
			now := time.Now().UTC()
			var card store.InventoryDetail
			ctx := t.Context()
			if e = db.AuthTransaction(ctx, func(tx *store.AuthTx) error {
				u, e := tx.CreateUser(store.NewUser{Profile: validate.UserInput{Username: "owner", Locale: "ru", Theme: "system", Timezone: "UTC"}, Role: store.RoleAdmin}, now)
				if e != nil {
					return e
				}
				if e = tx.SetSeed(u.ID, "fixture-enabled", true, -1); e != nil {
					return e
				}
				if e = tx.CreateSession(store.Session{ID: hashText(session), UserID: u.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), StepUpUntil: now.Add(time.Minute)}); e != nil {
					return e
				}
				record, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "Refusal", Host: endpoint.Addr().String(), Port: int(endpoint.Port())}, nil, now)
				if e != nil {
					return e
				}
				card, e = tx.InventoryDetail(record.ID)
				if e != nil {
					return e
				}
				if op == "verify" {
					if e = tx.AcceptHostKeyPin(card.ID, card.EndpointRevision, store.HostKeyPin{}, store.HostKeyPin{Fingerprint: digest, KeyType: keyType}, now); e != nil {
						return e
					}
					card, e = tx.InventoryDetail(record.ID)
				}
				return e
			}); e != nil {
				t.Fatal(e)
			}

			in := auth.Input{ID: strconv.FormatInt(card.ID, 10), Identity: map[string]json.RawMessage{
				"endpoint_revision": json.RawMessage(strconv.Quote(card.EndpointRevision)),
			}}
			if op == "accept" {
				in.Identity["fingerprint"] = json.RawMessage(strconv.Quote(digest))
				in.Identity["key_type"] = json.RawMessage(strconv.Quote(keyType))
				in.Identity["previous_fingerprint"] = json.RawMessage(`""`)
				in.Identity["previous_key_type"] = json.RawMessage(`""`)
			} else {
				in.Identity["username"] = json.RawMessage(`"fixture"`)
				in.Identity["method"] = json.RawMessage(`"password"`)
				in.Identity["password"] = json.RawMessage(`"fixture-only-secret"`)
			}
			// Bound even the unexpected path; there is no SSH service here.
			short, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			active = true
			var out auth.Result
			if op == "accept" {
				out, e = svc.AcceptHostKey(short, session, func() (auth.Input, error) { return in, nil })
			} else {
				out, e = svc.VerifyServerAccess(short, session, func() (auth.Input, error) { return in, nil })
			}
			active = false
			if !errors.Is(e, fault) || reads != 2 || out.Data != nil {
				t.Fatalf("second-read refusal was not terminal: %v, reads=%d", e, reads)
			}
			if e := listener.SetDeadline(time.Now().Add(20 * time.Millisecond)); e != nil {
				t.Fatal(e)
			}
			conn, e := listener.AcceptTCP()
			if e == nil {
				_ = conn.Close()
				t.Fatal("storage refusal permitted a connection")
			}
			if !errors.Is(e, os.ErrDeadlineExceeded) {
				t.Fatal(e)
			}
			if e = db.AuthTransaction(ctx, func(tx *store.AuthTx) error {
				got, e := tx.InventoryDetail(card.ID)
				if e != nil {
					return e
				}
				if got.HostKey != card.HostKey || got.EndpointRevision != card.EndpointRevision || got.Status != card.Status {
					t.Fatal("second-read refusal mutated the card")
				}
				saved, ok, e := tx.GetSession(hashText(session))
				if e != nil {
					return e
				}
				if !ok || !saved.LastSeenAt.Equal(now) {
					t.Fatal("failed authorization committed a session touch")
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
			events, n, e := db.ListAudit(ctx, audit.Filter{}, store.Page{Limit: 10})
			if e != nil || n != 0 || len(events) != 0 {
				t.Fatalf("refusal wrote an inspection intent or success: %d (%v)", n, e)
			}
		})
	}
}
