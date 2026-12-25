package store_test

import (
	"errors"
	"net/netip"
	"servox/internal/auth"
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/internal/validate"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestServiceProofReadRefusalsNeverPublishOrUnseal(t *testing.T) {
	for _, mode := range []string{"public SELECT", "private SELECT", "history SELECT", "public API history SELECT"} {
		t.Run(mode, func(t *testing.T) {
			active := false
			fault := errors.New("synthetic proof read refusal")
			db := store.AuthFaultFixture(t, func(q string) error {
				if active && ((mode == "public SELECT" && strings.HasPrefix(q, "SELECT public_key,created_at FROM server_credential")) || (mode == "private SELECT" && strings.HasPrefix(q, "SELECT private_key_enc FROM server_credential")) || ((mode == "history SELECT" || mode == "public API history SELECT") && q == "SELECT value FROM meta WHERE key=?")) {
					return fault
				}
				return nil
			})
			master := secrets.New(make([]byte, 32))
			defer master.Wipe()
			now := time.Now()
			const session = "synthetic proof refusal"
			var card store.InventoryServer
			var draft store.ServiceKeyDraft
			if e := db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
				u, e := tx.CreateUser(store.NewUser{Profile: validate.UserInput{Username: "owner", Locale: "ru", Theme: "system", Timezone: "UTC"}, Role: store.RoleAdmin}, now)
				if e != nil {
					return e
				}
				if e = tx.SetSeed(u.ID, "fixture-marker", true, -1); e != nil {
					return e
				}
				if e = tx.CreateSession(store.Session{ID: hashText(session), UserID: u.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), StepUpUntil: now.Add(4 * time.Minute)}); e != nil {
					return e
				}
				card, e = tx.SaveInventoryServer(0, validate.ServerInput{Name: "Local fixture", Host: "127.0.0.1", Port: 2222}, nil, now)
				if e != nil {
					return e
				}
				d, e := tx.InventoryDetail(card.ID)
				if e != nil {
					return e
				}
				if e = tx.AcceptHostKeyPin(card.ID, d.EndpointRevision, store.HostKeyPin{}, store.HostKeyPin{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}, now); e != nil {
					return e
				}
				d, e = tx.InventoryDetail(card.ID)
				if e != nil {
					return e
				}
				draft, e = tx.IssueServiceKeyDraft(card.ID, d.EndpointRevision, card.Name, master, now)
				return e
			}); e != nil {
				t.Fatal(e)
			}
			active = true
			var e error
			if mode == "public API history SELECT" {
				s := auth.New(db, master)
				target := netip.MustParseAddrPort("127.0.0.1:2222")
				s.ConfigureHostKeyCapabilities([]netip.AddrPort{target}, nil, nil, "fixture")
				out, err := s.Protected(t.Context(), session, "servers.service-key.get", func() (auth.Input, error) { return auth.Input{ID: strconv.FormatInt(card.ID, 10)}, nil })
				e = err
				if out.Data != nil {
					t.Fatal("failed public read published proof")
				}
			} else {
				e = db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
					if mode == "history SELECT" {
						_, e := tx.ServiceProofObservation(card.ID, draft, "fixture")
						return e
					}
					return tx.WithServiceProofSeed(card.ID, draft.EndpointRevision, draft.Fingerprint, master, func(secrets.Secret) error { t.Fatal("failed read unsealed draft"); return nil })
				})
			}
			active = false
			if !errors.Is(e, fault) {
				t.Fatal("expected scoped SQLite refusal", mode, e)
			}
			if e = db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
				d, e := tx.ServiceKeyDraft(card.ID)
				if e != nil || d != draft {
					t.Fatal("read failure changed draft")
				}
				return e
			}); e != nil {
				t.Fatal(e)
			}
		})
	}
}
