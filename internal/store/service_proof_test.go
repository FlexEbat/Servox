package store

import (
	"bytes"
	"errors"
	"servox/internal/secrets"
	"strings"
	"testing"
	"time"
)

func TestServiceProofDraftBoundSeedAndHistory(t *testing.T) {
	db, key, now := newStore(t), fixtureKey(t), time.Unix(100, 0).UTC()
	e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		a, b := pinnedKeyCard(t, tx, "Local A", now), pinnedKeyCard(t, tx, "Local B", now)
		first, e := tx.IssueServiceKeyDraft(a.ID, a.EndpointRevision, a.Name, key, now)
		if e != nil {
			return e
		}
		second, e := tx.IssueServiceKeyDraft(b.ID, b.EndpointRevision, b.Name, key, now)
		if e != nil {
			return e
		}
		var seedCopy []byte
		if e = tx.WithServiceProofSeed(a.ID, first.EndpointRevision, first.Fingerprint, key, func(seed secrets.Secret) error {
			seedCopy = seed.Reveal()
			if len(seedCopy) != 32 {
				t.Fatal("wrong seed length")
			}
			return nil
		}); e != nil {
			return e
		}
		if !bytes.Equal(seedCopy, make([]byte, 32)) {
			t.Fatal("owned seed not wiped")
		}
		var other string
		if e = tx.db.QueryRowContext(tx.ctx, "SELECT private_key_enc FROM server_credential WHERE server_id=?", b.ID).Scan(&other); e != nil {
			return e
		}
		var original string
		if e = tx.db.QueryRowContext(tx.ctx, "SELECT private_key_enc FROM server_credential WHERE server_id=?", a.ID).Scan(&original); e != nil {
			return e
		}
		if e = tx.exec("UPDATE server_credential SET private_key_enc=? WHERE server_id=?", other, a.ID); e != nil {
			return e
		}
		never := func(secrets.Secret) error { t.Fatal("unbound seed used"); return nil }
		if e = tx.WithServiceProofSeed(a.ID, first.EndpointRevision, first.Fingerprint, key, never); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("cross-row sealed seed accepted", e)
		}
		if e = tx.exec("UPDATE server_credential SET private_key_enc=? WHERE server_id=?", original, a.ID); e != nil {
			return e
		}
		if e = tx.WithServiceProofSeed(a.ID, first.EndpointRevision, second.Fingerprint, key, never); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("wrong draft accepted", e)
		}
		proof, e := tx.RecordServiceProof(a.ID, first.EndpointRevision, first.Fingerprint, "servox", true, now)
		if e != nil {
			return e
		}
		v, e := tx.ServiceKeyDraft(a.ID)
		if e != nil {
			return e
		}
		if v.EndpointRevision == first.EndpointRevision || proof.Outcome != "verified" {
			t.Fatal("no monotonic observation", proof)
		}
		p, e := tx.ServiceProofObservation(a.ID, v, "servox")
		if e != nil || p == nil || *p != proof {
			t.Fatal("proof history missing", e)
		}
		p, e = tx.ServiceProofObservation(a.ID, v, "other")
		if e != nil || p != nil {
			t.Fatal("wrong account history")
		}
		if _, e = tx.FlagHostKeyMismatch(a.ID, v.EndpointRevision); e != nil {
			return e
		}
		p, e = tx.ServiceProofObservation(a.ID, v, "servox")
		if e != nil || p != nil {
			t.Fatal("mismatch kept proof")
		}
		if _, e = tx.ObserveHostKey(a.ID, v.EndpointRevision, "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "ssh-ed25519"); e != nil {
			return e
		}
		p, e = tx.ServiceProofObservation(a.ID, v, "servox")
		if e != nil || p != nil {
			t.Fatal("old proof resurrected after matching key")
		}
		if _, e = tx.RecordServiceProof(a.ID, v.EndpointRevision, v.Fingerprint, "servox", true, now); e != nil {
			return e
		}
		v, e = tx.ServiceKeyDraft(a.ID)
		if e != nil {
			return e
		}
		if _, e = tx.DiscardServiceKeyDraft(a.ID, v.EndpointRevision, a.Name, v.Fingerprint, now); e != nil {
			return e
		}
		raw, e := tx.Meta(serviceProofMarker(a.ID))
		if e != nil || raw != "" {
			t.Fatal("discard retained proof")
		}
		return tx.ForgetInventoryServer(b.ID, b.Name)
	})
	if e != nil {
		t.Fatal(e)
	}
}

func TestServiceProofProjectionAndLocalWriteFaults(t *testing.T) {
	for _, mode := range []string{"history", "bad updated_at", "meta write", "revision write", "named", "wrong account", "bad timestamp"} {
		t.Run(mode, func(t *testing.T) {
			db, key, now := newStore(t), fixtureKey(t), time.Unix(100, 0).UTC()
			var card InventoryDetail
			var draft ServiceKeyDraft
			if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				card = pinnedKeyCard(t, tx, "Local", now)
				var e error
				draft, e = tx.IssueServiceKeyDraft(card.ID, card.EndpointRevision, card.Name, key, now)
				if e != nil {
					return e
				}
				switch mode {
				case "meta write":
					return tx.exec("CREATE TRIGGER refusal BEFORE INSERT ON meta WHEN NEW.key GLOB 'inventory.service-proof.*' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END")
				case "revision write":
					return tx.exec("CREATE TRIGGER refusal BEFORE UPDATE OF updated_at ON server BEGIN SELECT RAISE(ABORT,'fixture refusal'); END")
				case "bad updated_at":
					if e = tx.exec("UPDATE server SET updated_at='invalid' WHERE id=?", card.ID); e != nil {
						return e
					}
				case "named":
					if e = tx.exec("UPDATE server SET host='fixture.example' WHERE id=?", card.ID); e != nil {
						return e
					}
				}
				draft, e = tx.ServiceKeyDraft(card.ID)
				return e
			}); e != nil {
				t.Fatal(e)
			}
			e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				account := "servox"
				at := now
				if mode == "wrong account" {
					account = "root"
				}
				if mode == "bad timestamp" {
					at = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
				}
				v, e := tx.RecordServiceProof(card.ID, draft.EndpointRevision, draft.Fingerprint, account, false, at)
				if e != nil {
					return e
				}
				if v.Outcome != "unconfirmed" {
					t.Fatal("wrong outcome")
				}
				return nil
			})
			if (e == nil) != (mode == "history") {
				t.Fatal("wrong write refusal", mode, e)
			}
			if e = db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				cur, e := tx.ServiceKeyDraft(card.ID)
				if e != nil {
					return e
				}
				raw, e := tx.Meta(serviceProofMarker(card.ID))
				if e != nil {
					return e
				}
				if mode != "history" {
					if raw != "" || cur.EndpointRevision != draft.EndpointRevision {
						t.Fatal("partial proof committed")
					}
					return nil
				}
				if _, e = tx.ServiceProofObservation(999, cur, "servox"); !errors.Is(e, ErrInventoryNotFound) {
					t.Fatal("missing card proof")
				}
				if _, _, e = tx.ServiceProofDraft(999, cur.EndpointRevision, cur.Fingerprint); !errors.Is(e, ErrInventoryNotFound) {
					t.Fatal("missing proof target")
				}
				if _, e = tx.RecordServiceProof(card.ID, draft.EndpointRevision, cur.Fingerprint, "servox", true, now); !errors.Is(e, ErrInventoryConflict) {
					t.Fatal("stale proof accepted")
				}
				p, e := tx.ServiceProofObservation(card.ID, cur, "servox")
				if e != nil || p == nil {
					t.Fatal("valid record not projected")
				}
				for _, malformed := range []string{"", strings.Repeat("x", 513), "{", strings.Replace(raw, "unconfirmed", "unknown", 1), strings.Replace(raw, p.CheckedAt, "bad", 1), strings.Replace(raw, p.CheckedAt, "0000-01-01T00:00:00.000000000Z", 1), raw + " "} {
					if e = tx.SetMeta(serviceProofMarker(card.ID), malformed); e != nil {
						return e
					}
					p, e := tx.ServiceProofObservation(card.ID, cur, "servox")
					if e != nil || p != nil {
						t.Fatal("malformed history projected")
					}
				}
				if e = tx.SetMeta(serviceProofMarker(card.ID), raw); e != nil {
					return e
				}
				if e = tx.ForgetInventoryServer(card.ID, card.Name); e != nil {
					return e
				}
				last, e := tx.Meta(serviceProofMarker(card.ID))
				if e != nil || last != "" {
					t.Fatal("forget kept proof marker")
				}
				return e
			}); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestServiceProofSeedMatchesOnlyCanonicalOwnPublic(t *testing.T) {
	key := secrets.New(make([]byte, 31))
	defer key.Wipe()
	if serviceProofSeedMatches(key, "") {
		t.Fatal("invalid seed size")
	}
	db, master, now := newStore(t), fixtureKey(t), time.Unix(100, 0).UTC()
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		card := pinnedKeyCard(t, tx, "Proof fixture", now)
		draft, e := tx.IssueServiceKeyDraft(card.ID, card.EndpointRevision, card.Name, master, now)
		if e != nil {
			return e
		}
		other := secrets.New(make([]byte, 32))
		defer other.Wipe()
		sealed, e := secrets.Seal(master, serviceKeyPurpose, card.ID, other)
		if e != nil {
			return e
		}
		if e = tx.exec("UPDATE server_credential SET private_key_enc=? WHERE server_id=?", sealed, card.ID); e != nil {
			return e
		}
		// The ciphertext is authentic for this row, but its derived public key
		// disagrees with the committed public metadata. Never expose the seed.
		e = tx.WithServiceProofSeed(card.ID, draft.EndpointRevision, draft.Fingerprint, master, func(secrets.Secret) error { t.Fatal("wrong seed used"); return nil })
		if !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("wrong seed accepted", e)
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}
