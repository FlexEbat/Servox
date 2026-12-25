package store_test

import (
	"encoding/json"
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

// Read probes only: every actual authorization/projection SQL statement is
// failed one at a time in the real SQLite driver. In particular failure of the
// second policy read or its generation must not expose promotion authority.
func TestServiceCandidatePolicyReadFailures(t *testing.T) {
	run := func(failAt int) (int, error) {
		t.Helper()
		active := false
		seen := 0
		failure := errors.New("fixture read unavailable")
		db := store.AuthFaultFixture(t, func(q string) error {
			if active && (strings.HasPrefix(q, "SELECT value FROM setting") || strings.HasPrefix(q, "SELECT value FROM meta")) {
				seen++
				if seen == failAt {
					return failure
				}
			}
			return nil
		})
		key := secrets.New(make([]byte, 32))
		defer key.Wipe()
		s := auth.New(db, key)
		target := netip.MustParseAddrPort("127.0.0.1:2222")
		s.ConfigureHostKeyCapabilities([]netip.AddrPort{target}, nil, []netip.AddrPort{target}, "fixture")
		now := time.Now()
		const session = "candidate synthetic session"
		var card store.InventoryServer
		if e := db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
			u, e := tx.CreateUser(store.NewUser{Profile: validate.UserInput{Username: "owner", Locale: "ru", Theme: "dark", Timezone: "UTC"}, Role: store.RoleAdmin}, now)
			if e != nil {
				return e
			}
			if e = tx.SetSeed(u.ID, "fixture-only", true, -1); e != nil {
				return e
			}
			if e = tx.CreateSession(store.Session{ID: hashText(session), UserID: u.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), StepUpUntil: now.Add(4 * time.Minute)}); e != nil {
				return e
			}
			card, e = tx.SaveInventoryServer(0, validate.ServerInput{Name: "Fixture", Host: "127.0.0.1", Port: 2222}, nil, now)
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
			draft, e := tx.IssueServiceKeyDraft(card.ID, d.EndpointRevision, card.Name, key, now)
			if e != nil {
				return e
			}
			return tx.IssueServiceCandidate(card.ID, store.CandidateExpectation{Revision: draft.EndpointRevision, Name: card.Name, CurrentFingerprint: draft.Fingerprint}, key, now)
		}); e != nil {
			t.Fatal(e)
		}
		active = true
		res, e := s.Protected(t.Context(), session, "servers.service-key.candidate_get", func() (auth.Input, error) { return auth.Input{ID: strconv.FormatInt(card.ID, 10)}, nil })
		active = false
		if e == nil {
			raw, _ := json.Marshal(res.Data)
			var v store.ServiceCandidate
			if json.Unmarshal(raw, &v) != nil {
				t.Fatal("bad projection")
			}
			if failAt == 0 && !v.ProofAvailable || failAt > 0 && (v.PromoteAvailable || v.ProofAvailable) {
				t.Fatal("unexpected capability", failAt)
			}
		}
		return seen, e
	}
	n, e := run(0)
	if n == 0 || e != nil {
		t.Fatal("control", n, e)
	}
	for i := 1; i <= n; i++ {
		_, _ = run(i)
	}
}
