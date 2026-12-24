package sshx_test

import (
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/internal/testutil"
	"servox/internal/validate"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Verify the draft's public wire format with the SSH library, independently
// of the storage encoder. This test never opens a transport or uses a seed.
func TestInventoryDraftPublicKeyFormat(t *testing.T) {
	db := testutil.Storage(t)
	key := secrets.New(make([]byte, 32))
	defer key.Wipe()
	now := time.Now()
	fingerprints := map[string]bool{}
	e := db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
		for _, name := range []string{"Synthetic A", "Synthetic B"} {
			card, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: name, Host: "fixture.invalid", Port: 2222}, nil, now)
			if e != nil {
				return e
			}
			detail, e := tx.InventoryDetail(card.ID)
			if e != nil {
				return e
			}
			if e = tx.AcceptHostKeyPin(card.ID, detail.EndpointRevision, store.HostKeyPin{}, store.HostKeyPin{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}, now); e != nil {
				return e
			}
			detail, e = tx.InventoryDetail(card.ID)
			if e != nil {
				return e
			}
			draft, e := tx.IssueServiceKeyDraft(card.ID, detail.EndpointRevision, name, key, now)
			if e != nil {
				return e
			}
			public, comment, options, rest, e := ssh.ParseAuthorizedKey([]byte(draft.PublicKey))
			if e != nil || comment != "" || len(options) != 0 || len(rest) != 0 || public.Type() != ssh.KeyAlgoED25519 || ssh.FingerprintSHA256(public) != draft.Fingerprint || fingerprints[draft.Fingerprint] {
				t.Fatal("invalid or duplicate public draft")
			}
			fingerprints[draft.Fingerprint] = true
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
}
