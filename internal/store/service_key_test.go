package store

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"servox/internal/secrets"
	"servox/internal/validate"
	"strings"
	"testing"
	"time"
)

func pinnedKeyCard(t *testing.T, tx *AuthTx, name string, now time.Time) InventoryDetail {
	t.Helper()
	v, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: name, Host: "127.0.0.1", Port: 2222}, nil, now)
	if e != nil {
		t.Fatal(e)
	}
	card, e := tx.InventoryDetail(v.ID)
	if e != nil {
		t.Fatal(e)
	}
	if e = tx.AcceptHostKeyPin(v.ID, card.EndpointRevision, HostKeyPin{}, HostKeyPin{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}, now); e != nil {
		t.Fatal(e)
	}
	card, e = tx.InventoryDetail(v.ID)
	if e != nil {
		t.Fatal(e)
	}
	return card
}

func TestInventoryServiceKeyDraftDistinctSealedAndExplicit(t *testing.T) {
	db := newStore(t)
	key := fixtureKey(t)
	now := time.Unix(100, 0).UTC()
	e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		a, b := pinnedKeyCard(t, tx, "Local A", now), pinnedKeyCard(t, tx, "Local B", now)
		blank, e := tx.ServiceKeyDraft(a.ID)
		if e != nil || blank.State != "absent" || blank.EndpointRevision != a.EndpointRevision {
			t.Fatal("missing empty draft", e)
		}
		first, e := tx.IssueServiceKeyDraft(a.ID, a.EndpointRevision, a.Name, key, now)
		if e != nil {
			t.Fatal(e)
		}
		second, e := tx.IssueServiceKeyDraft(b.ID, b.EndpointRevision, b.Name, key, now)
		if e != nil {
			t.Fatal(e)
		}
		if first.State != "local_only" || second.State != "local_only" || first.PublicKey == second.PublicKey || first.Fingerprint == second.Fingerprint || first.EndpointRevision == a.EndpointRevision {
			t.Fatal("distinct draft identity or revision missing")
		}
		var sealed, other, rotate, prev string
		if e = tx.db.QueryRowContext(tx.ctx, "SELECT private_key_enc,rotate_after,prev_public_key FROM server_credential WHERE server_id=?", a.ID).Scan(&sealed, &rotate, &prev); e != nil {
			return e
		}
		if e = tx.db.QueryRowContext(tx.ctx, "SELECT private_key_enc FROM server_credential WHERE server_id=?", b.ID).Scan(&other); e != nil {
			return e
		}
		seed, e := secrets.Open(key, serviceKeyPurpose, a.ID, sealed)
		if e != nil {
			t.Fatal(e)
		}
		defer seed.Wipe()
		seedB, e := secrets.Open(key, serviceKeyPurpose, b.ID, other)
		if e != nil {
			t.Fatal(e)
		}
		defer seedB.Wipe()
		if len(seed.Reveal()) != 32 || bytes.Equal(seed.Reveal(), seedB.Reveal()) || rotate != "" || prev != "" {
			t.Fatal("draft key seed or inactive columns invalid")
		}
		if bad, e := secrets.Open(key, serviceKeyPurpose, b.ID, sealed); e == nil {
			bad.Wipe()
			t.Fatal("cross-row AAD accepted")
		}
		current, e := tx.InventoryDetail(a.ID)
		if e != nil || !current.InventoryOnly || current.Status != "unknown" || current.EndpointRevision != first.EndpointRevision {
			t.Fatal("draft activated or lost card ownership")
		}
		if _, e = tx.IssueServiceKeyDraft(a.ID, first.EndpointRevision, a.Name, key, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("duplicate issuance accepted")
		}
		if e = tx.AcceptHostKeyPin(a.ID, first.EndpointRevision, current.HostKey, HostKeyPin{Fingerprint: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA", KeyType: "ssh-ed25519"}, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("pin replacement while draft exists")
		}
		if _, e = tx.DiscardServiceKeyDraft(a.ID, a.EndpointRevision, a.Name, first.Fingerprint, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("stale discard accepted")
		}
		if _, e = tx.DiscardServiceKeyDraft(a.ID, first.EndpointRevision, a.Name, second.Fingerprint, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("wrong draft discarded")
		}
		if _, e = tx.FlagHostKeyMismatch(a.ID, first.EndpointRevision); e != nil {
			return e
		}
		blank, e = tx.DiscardServiceKeyDraft(a.ID, first.EndpointRevision, a.Name, first.Fingerprint, now)
		if e != nil || blank.State != "absent" || blank.EndpointRevision == a.EndpointRevision || blank.EndpointRevision == first.EndpointRevision {
			t.Fatal("discard did not clear draft with monotonic revision", e)
		}
		if _, e = tx.IssueServiceKeyDraft(a.ID, blank.EndpointRevision, a.Name, key, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("mismatch permitted issuance")
		}
		if e = tx.ForgetInventoryServer(b.ID, b.Name); e != nil {
			return e
		}
		var count int
		if e = tx.db.QueryRowContext(tx.ctx, "SELECT count(*) FROM server_credential").Scan(&count); e != nil {
			return e
		}
		if count != 0 {
			t.Fatal("discard/forget retained active draft row")
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
}

func TestInventoryServiceKeyDraftRekeyAndCanary(t *testing.T) {
	dir := privateStoreDir(t)
	db, e := Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = db.Close() }()
	old, next := fixtureKey(t), fixtureKey(t)
	if e = db.CheckKey(t.Context(), old); e != nil {
		t.Fatal(e)
	}
	var card InventoryDetail
	var draft ServiceKeyDraft
	var saved secrets.Secret
	defer saved.Wipe()
	now := time.Unix(100, 0).UTC()
	e = db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		card = pinnedKeyCard(t, tx, "Local rekey", now)
		draft, e = tx.IssueServiceKeyDraft(card.ID, card.EndpointRevision, card.Name, old, now)
		if e != nil {
			return e
		}
		var enc string
		if e = tx.db.QueryRowContext(tx.ctx, "SELECT private_key_enc FROM server_credential WHERE server_id=?", card.ID).Scan(&enc); e != nil {
			return e
		}
		saved, e = secrets.Open(old, serviceKeyPurpose, card.ID, enc)
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	private := ed25519.NewKeyFromSeed(saved.Reveal())
	defer clear(private)
	wire := append([]byte(ed25519WirePrefix), private[ed25519.SeedSize:]...)
	if draft.PublicKey != serviceKeyPrefix+base64.StdEncoding.EncodeToString(wire) {
		t.Fatal("public key does not correspond to sealed seed")
	}
	assertNoPlain := func() {
		t.Helper()
		for _, name := range []string{"main.db", "main.db-wal"} {
			data, e := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- filenames fixed inside this test's private directory.
			if errors.Is(e, os.ErrNotExist) {
				continue
			}
			if e != nil {
				t.Fatal(e)
			}
			for _, needle := range [][]byte{saved.Reveal(), private, []byte(base64.StdEncoding.EncodeToString(saved.Reveal())), []byte(hex.EncodeToString(saved.Reveal()))} {
				if bytes.Contains(data, needle) {
					t.Fatal("plaintext draft key reached disk")
				}
			}
		}
	}
	assertNoPlain()
	backup, e := db.Rekey(t.Context(), old, next, func(p string, i int64, v string) (string, error) { return secrets.Rewrap(old, next, p, i, v) })
	if e != nil || backup == "" {
		t.Fatal("draft rekey failed", e)
	}
	e = db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		v, e := tx.ServiceKeyDraft(card.ID)
		if e != nil || v != draft {
			t.Fatal("rekey changed public projection")
		}
		if e = tx.WithServiceProofSeed(card.ID, draft.EndpointRevision, draft.Fingerprint, next, func(seed secrets.Secret) error {
			if !bytes.Equal(seed.Reveal(), saved.Reveal()) {
				t.Fatal("rekey changed proof seed")
			}
			return nil
		}); e != nil {
			return e
		}
		if e = tx.WithServiceProofSeed(card.ID, draft.EndpointRevision, draft.Fingerprint, old, func(secrets.Secret) error { t.Fatal("old master used for proof"); return nil }); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("old master accepted proof seed")
		}
		var enc string
		if e = tx.db.QueryRowContext(tx.ctx, "SELECT private_key_enc FROM server_credential WHERE server_id=?", card.ID).Scan(&enc); e != nil {
			return e
		}
		if bad, e := secrets.Open(old, serviceKeyPurpose, card.ID, enc); e == nil {
			bad.Wipe()
			t.Fatal("old master still opens new ciphertext")
		}
		seed, e := secrets.Open(next, serviceKeyPurpose, card.ID, enc)
		if e != nil {
			return e
		}
		defer seed.Wipe()
		if !bytes.Equal(seed.Reveal(), saved.Reveal()) {
			t.Fatal("rekey changed private seed")
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	assertNoPlain()
}

func TestInventoryServiceKeyDraftFailurePaths(t *testing.T) {
	for _, mode := range []string{"invalid master", "insert row", "insert marker", "issue revision", "discard row", "discard marker", "discard revision", "duplicate public"} {
		t.Run(mode, func(t *testing.T) {
			db := newStore(t)
			key := fixtureKey(t)
			now := time.Unix(100, 0).UTC()
			var card InventoryDetail
			var draft ServiceKeyDraft
			discard := strings.HasPrefix(mode, "discard")
			duplicate := mode == "duplicate public"
			if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				card = pinnedKeyCard(t, tx, "Local fault", now)
				if discard || duplicate {
					var e error
					draft, e = tx.IssueServiceKeyDraft(card.ID, card.EndpointRevision, card.Name, key, now)
					if e != nil {
						return e
					}
				}
				stmt := map[string]string{
					"insert row":       "CREATE TRIGGER refusal BEFORE INSERT ON server_credential BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
					"insert marker":    "CREATE TRIGGER refusal BEFORE INSERT ON meta WHEN new.key GLOB 'inventory.key.*' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
					"issue revision":   "CREATE TRIGGER refusal BEFORE UPDATE OF updated_at ON server BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
					"discard row":      "CREATE TRIGGER refusal BEFORE DELETE ON server_credential BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
					"discard marker":   "CREATE TRIGGER refusal BEFORE DELETE ON meta WHEN old.key GLOB 'inventory.key.*' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
					"discard revision": "CREATE TRIGGER refusal BEFORE UPDATE OF updated_at ON server BEGIN SELECT RAISE(ABORT,'fixture refusal'); END",
				}[mode]
				if stmt != "" {
					return tx.exec(stmt)
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
			e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				if discard {
					_, e := tx.DiscardServiceKeyDraft(card.ID, draft.EndpointRevision, card.Name, draft.Fingerprint, now)
					return e
				}
				if duplicate {
					_, e := tx.insertServiceKeyDraft(card.ID, draft.PublicKey, "unused-fixture", stamp(now))
					return e
				}
				k := key
				if mode == "invalid master" {
					k = secrets.Secret{}
				}
				_, e := tx.IssueServiceKeyDraft(card.ID, card.EndpointRevision, card.Name, k, now)
				return e
			})
			if e == nil {
				t.Fatal("fault accepted")
			}
			e = db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				got, e := tx.ServiceKeyDraft(card.ID)
				if e != nil {
					return e
				}
				if discard || duplicate {
					if got != draft {
						t.Fatal("failed discard changed draft")
					}
				} else if got.State != "absent" || got.EndpointRevision != card.EndpointRevision {
					t.Fatal("failed issuance changed draft")
				}
				return nil
			})
			if e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestInventoryServiceKeyDraftShapeAndStaleName(t *testing.T) {
	db := newStore(t)
	key := fixtureKey(t)
	now := time.Unix(100, 0).UTC()
	var card InventoryDetail
	var draft ServiceKeyDraft
	var originalCiphertext string
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		blank, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "Unpinned", Host: "fixture.invalid", Port: 2222}, nil, now)
		if e != nil {
			return e
		}
		if _, e = tx.ServiceKeyDraft(blank.ID); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("unpinned projection")
		}
		unpinned, e := tx.InventoryDetail(blank.ID)
		if e != nil {
			return e
		}
		if _, e = tx.IssueServiceKeyDraft(blank.ID, unpinned.EndpointRevision, unpinned.Name, key, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("unpinned issuance accepted", e)
		}
		if _, e = tx.DiscardServiceKeyDraft(blank.ID, unpinned.EndpointRevision, unpinned.Name, "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("unpinned discard accepted", e)
		}

		card = pinnedKeyCard(t, tx, "Local shape", now)
		if _, e = tx.ServiceKeyDraft(999999); !errors.Is(e, ErrInventoryNotFound) {
			t.Fatal("missing card accepted")
		}
		if _, e = tx.IssueServiceKeyDraft(card.ID, card.EndpointRevision, "Wrong", key, now); !errors.Is(e, ErrInventoryConfirmation) {
			t.Fatal("wrong name accepted")
		}
		if _, e = tx.DiscardServiceKeyDraft(card.ID, card.EndpointRevision, card.Name, "any", now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("absent discard accepted")
		}
		draft, e = tx.IssueServiceKeyDraft(card.ID, card.EndpointRevision, card.Name, key, now)
		if e != nil {
			return e
		}
		return tx.db.QueryRowContext(tx.ctx, "SELECT private_key_enc FROM server_credential WHERE server_id=?", card.ID).Scan(&originalCiphertext)
	}); e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"missing marker", "orphan marker", "bad marker", "active rotation", "bad ciphertext", "bad public", "bad timestamp"} {
		t.Run(mode, func(t *testing.T) {
			if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				switch mode {
				case "missing marker":
					return tx.exec("DELETE FROM meta WHERE key=?", serviceKeyMarker(card.ID))
				case "orphan marker":
					return tx.exec("DELETE FROM server_credential WHERE server_id=?", card.ID)
				case "bad marker":
					return tx.exec("UPDATE meta SET value='managed' WHERE key=?", serviceKeyMarker(card.ID))
				case "active rotation":
					return tx.exec("UPDATE server_credential SET rotate_after='scheduled' WHERE server_id=?", card.ID)
				case "bad ciphertext":
					return tx.exec("UPDATE server_credential SET private_key_enc='unrecognized' WHERE server_id=?", card.ID)
				case "bad public":
					return tx.exec("UPDATE server_credential SET public_key=? WHERE server_id=?", serviceKeyPrefix+strings.Repeat("A", 68), card.ID)
				default:
					return tx.exec("UPDATE server_credential SET created_at='invalid' WHERE server_id=?", card.ID)
				}
			}); e != nil {
				t.Fatal(e)
			}
			if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				if _, e := tx.ServiceKeyDraft(card.ID); !errors.Is(e, ErrInventoryConflict) {
					t.Fatal("invalid draft projected", e)
				}
				if _, e := tx.DiscardServiceKeyDraft(card.ID, draft.EndpointRevision, card.Name, draft.Fingerprint, now); !errors.Is(e, ErrInventoryConflict) {
					t.Fatal("invalid draft removed", e)
				}
				if e := tx.ForgetInventoryServer(card.ID, card.Name); !errors.Is(e, ErrInventoryConflict) {
					t.Fatal("invalid draft removed through forget", e)
				}
				// Restore only the known fixture state for the next independent case.
				switch mode {
				case "missing marker":
					return tx.exec("INSERT INTO meta(key,value) VALUES(?,'local-v1')", serviceKeyMarker(card.ID))
				case "orphan marker":
					return tx.exec("INSERT INTO server_credential(server_id,public_key,private_key_enc,created_at,rotate_after,prev_public_key) VALUES(?,?,?,?,'','')", card.ID, draft.PublicKey, originalCiphertext, draft.CreatedAt)
				case "bad marker":
					return tx.exec("UPDATE meta SET value='local-v1' WHERE key=?", serviceKeyMarker(card.ID))
				case "active rotation":
					return tx.exec("UPDATE server_credential SET rotate_after='' WHERE server_id=?", card.ID)
				case "bad ciphertext":
					return tx.exec("UPDATE server_credential SET private_key_enc=? WHERE server_id=?", originalCiphertext, card.ID)
				case "bad public":
					return tx.exec("UPDATE server_credential SET public_key=? WHERE server_id=?", draft.PublicKey, card.ID)
				default:
					return tx.exec("UPDATE server_credential SET created_at=? WHERE server_id=?", draft.CreatedAt, card.ID)
				}
			}); e != nil {
				t.Fatal(e)
			}
		})
	}
	for _, public := range []string{"invalid", serviceKeyPrefix + "short", serviceKeyPrefix + strings.Repeat("!", 68)} {
		if _, ok := serviceKeyFingerprint(public); ok {
			t.Fatal("invalid public blob accepted")
		}
	}
}

func TestInventoryServiceKeyConcurrentIssueAndRevision(t *testing.T) {
	db := newStore(t)
	key := fixtureKey(t)
	now := time.Unix(100, 0).UTC()
	var card InventoryDetail
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error { card = pinnedKeyCard(t, tx, "Local race", now); return nil }); e != nil {
		t.Fatal(e)
	}
	errs := make(chan error, 2)
	start := make(chan struct{})
	for range 2 {
		go func() {
			<-start
			errs <- db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				_, e := tx.IssueServiceKeyDraft(card.ID, card.EndpointRevision, card.Name, key, now)
				return e
			})
		}()
	}
	close(start)
	successes, conflicts := 0, 0
	for range 2 {
		e := <-errs
		if e == nil {
			successes++
		} else if errors.Is(e, ErrInventoryConflict) {
			conflicts++
		} else {
			t.Fatal(e)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatal("concurrent issuance not exclusive")
	}
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		draft, e := tx.ServiceKeyDraft(card.ID)
		if e != nil {
			return e
		}
		patch := card.ServerInput
		patch.Description = "updated"
		if _, e = tx.SaveInventoryServer(card.ID, patch, card.GroupID, now); e != nil {
			return e
		}
		second, e := tx.ServiceKeyDraft(card.ID)
		if e != nil {
			return e
		}
		if second.EndpointRevision == draft.EndpointRevision || second.EndpointRevision == card.EndpointRevision {
			t.Fatal("metadata mutation reused revision")
		}
		if _, e = tx.DiscardServiceKeyDraft(card.ID, draft.EndpointRevision, card.Name, draft.Fingerprint, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("stale discard after edit")
		}
		if _, e = tx.SetInventoryMaintenance(card.ID, "", now); e != nil {
			return e
		}
		third, e := tx.ServiceKeyDraft(card.ID)
		if e != nil {
			return e
		}
		if third.EndpointRevision == second.EndpointRevision {
			t.Fatal("maintenance reused revision")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestInventoryServiceKeyDefensiveReadAndTimestamp(t *testing.T) {
	db := newStore(t)
	key := fixtureKey(t)
	now := time.Unix(100, 0).UTC()
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		card := pinnedKeyCard(t, tx, "Local invalid time", now)
		row, e := tx.InventoryHostKeyTarget(card.ID)
		if e != nil {
			return e
		}
		row.HasDraft = true
		if _, e = tx.serviceKeyProjection(card.ID, row); e == nil {
			t.Fatal("missing draft projection accepted")
		}
		if e = tx.exec("UPDATE server SET host_key_fingerprint='invalid' WHERE id=?", card.ID); e != nil {
			return e
		}
		if e = tx.ForgetInventoryServer(card.ID, card.Name); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("corrupt pin forget accepted")
		}
		if e = tx.exec("UPDATE server SET host_key_fingerprint=? WHERE id=?", card.HostKey.Fingerprint, card.ID); e != nil {
			return e
		}
		if e = tx.exec("UPDATE server SET updated_at='invalid' WHERE id=?", card.ID); e != nil {
			return e
		}
		row, e = tx.InventoryHostKeyTarget(card.ID)
		if e != nil {
			return e
		}
		if _, e = tx.SaveInventoryServer(card.ID, card.ServerInput, nil, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("invalid committed revision time accepted")
		}
		if _, e = tx.SetInventoryMaintenance(card.ID, "", now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("invalid maintenance time accepted")
		}
		if e = tx.AcceptHostKeyPin(card.ID, row.Revision, row.Pin, row.Pin, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("invalid pin time accepted")
		}
		if _, e = tx.IssueServiceKeyDraft(card.ID, row.Revision, card.Name, key, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("invalid draft time accepted")
		}
		if e = tx.exec("DROP TABLE server_credential"); e != nil {
			return e
		}
		if _, e = tx.insertServiceKeyDraft(card.ID, "unused", "unused", stamp(now)); e == nil {
			t.Fatal("missing credential table ignored")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestInventoryServiceKeyCorruptSameLengthPublicIsReadOnly(t *testing.T) {
	t.Run("BUG-52: malformed local wire/date cannot become an editable target", func(t *testing.T) {
		db := newStore(t)
		key := fixtureKey(t)
		now := time.Unix(100, 0).UTC()
		e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
			card := pinnedKeyCard(t, tx, "Local corrupt draft", now)
			draft, e := tx.IssueServiceKeyDraft(card.ID, card.EndpointRevision, card.Name, key, now)
			if e != nil {
				return e
			}
			row, e := tx.InventoryHostKeyTarget(card.ID)
			if e != nil {
				return e
			}
			var valid int
			for _, args := range [][]any{{nil, draft.CreatedAt}, {draft.PublicKey, nil}, {[]byte(draft.PublicKey), draft.CreatedAt}} {
				if e = tx.db.QueryRowContext(tx.ctx, "SELECT servox_service_key_public_valid(?,?)", args...).Scan(&valid); e != nil || valid != 0 {
					t.Fatal("nontext public metadata accepted", e)
				}
			}
			for _, mode := range []string{"same-length wire", "invalid date", "noncanonical date"} {
				if mode == "same-length wire" {
					// Canonical width and prefix with a deliberately incorrect wire header.
					if e = tx.exec("UPDATE server_credential SET public_key=? WHERE server_id=?", serviceKeyPrefix+strings.Repeat("A", 68), card.ID); e != nil {
						return e
					}
				} else {
					created := "invalid"
					if mode == "noncanonical date" {
						created = now.Format(time.RFC3339)
					}
					if e = tx.exec("UPDATE server_credential SET created_at=? WHERE server_id=?", created, card.ID); e != nil {
						return e
					}
				}
				// The narrower projection uses the same canonical check even if a stale
				// already-read target reaches it defensively.
				if _, e = tx.serviceKeyProjection(card.ID, row); !errors.Is(e, ErrInventoryConflict) {
					t.Fatal("invalid draft projected directly")
				}
				got, e := tx.InventoryServer(card.ID)
				if e != nil || got.InventoryOnly {
					t.Fatal("corrupt draft listed as editable")
				}
				detail, e := tx.InventoryDetail(card.ID)
				if e != nil || detail.InventoryOnly || detail.EndpointRevision != "" || detail.HostKey != (HostKeyPin{}) {
					t.Fatal("corrupt draft projected as trusted")
				}
				list, _, e := tx.InventoryServers(InventoryFilter{}, Page{Limit: 20})
				if e != nil || len(list) != 1 || list[0].InventoryOnly {
					t.Fatal("corrupt card list editable")
				}
				if target, e := tx.InventoryHostKeyTarget(card.ID); !errors.Is(e, ErrInventoryConflict) || target != (HostKeyTarget{}) {
					t.Fatal("corrupt credential permitted inspection")
				}
				if _, e = tx.ServiceKeyDraft(card.ID); !errors.Is(e, ErrInventoryConflict) {
					t.Fatal("corrupt credential projected")
				}
				if e = tx.exec("UPDATE server_credential SET public_key=?, created_at=? WHERE server_id=?", draft.PublicKey, draft.CreatedAt, card.ID); e != nil {
					return e
				}
			}
			return nil
		})
		if e != nil {
			t.Fatal(e)
		}
	})
}
