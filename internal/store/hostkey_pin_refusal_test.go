package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"servox/internal/validate"
)

func TestHostKeyOperationsRejectMissingAndStaleCards(t *testing.T) {
	db := newStore(t)
	now := time.Unix(100, 0).UTC()
	pin := HostKeyPin{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}
	var card InventoryDetail
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		v, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "Refusal fixture", Host: "record.invalid", Port: 2222}, nil, now)
		if e != nil {
			return e
		}
		card, e = tx.InventoryDetail(v.ID)
		return e
	}); e != nil {
		t.Fatal(e)
	}

	for _, test := range []struct {
		name string
		run  func(*AuthTx) error
		want error
	}{
		{"observe missing", func(tx *AuthTx) error {
			mismatch, e := tx.ObserveHostKey(999, card.EndpointRevision, pin.Fingerprint, pin.KeyType)
			if mismatch {
				t.Error("missing card claimed a mismatch")
			}
			return e
		}, ErrInventoryNotFound},
		{"pin missing", func(tx *AuthTx) error {
			return tx.AcceptHostKeyPin(999, card.EndpointRevision, HostKeyPin{}, pin, now)
		}, ErrInventoryNotFound},
		{"flag missing", func(tx *AuthTx) error {
			_, e := tx.FlagHostKeyMismatch(999, card.EndpointRevision)
			return e
		}, ErrInventoryNotFound},
		{"DNS missing", func(tx *AuthTx) error {
			return tx.RecordDNSOffline(999, card.EndpointRevision)
		}, ErrInventoryNotFound},
		{"flag unpinned", func(tx *AuthTx) error {
			_, e := tx.FlagHostKeyMismatch(card.ID, card.EndpointRevision)
			return e
		}, ErrInventoryConflict},
		{"DNS stale", func(tx *AuthTx) error {
			return tx.RecordDNSOffline(card.ID, strings.Repeat("0", 64))
		}, ErrInventoryConflict},
	} {
		t.Run(test.name, func(t *testing.T) {
			if e := db.AuthTransaction(t.Context(), test.run); !errors.Is(e, test.want) {
				t.Fatalf("got %v; want %v", e, test.want)
			}
			if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				got, e := tx.InventoryDetail(card.ID)
				if e != nil {
					return e
				}
				if got.Status != card.Status || got.HostKey != card.HostKey || got.EndpointRevision != card.EndpointRevision {
					t.Fatal("refusal changed the committed card")
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestHostKeyPinWriteRefusalRollsBack(t *testing.T) {
	db := newStore(t)
	now := time.Unix(100, 0).UTC()
	pin := HostKeyPin{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}
	var card InventoryDetail
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		v, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "Write refusal", Host: "record.invalid", Port: 2222}, nil, now)
		if e != nil {
			return e
		}
		card, e = tx.InventoryDetail(v.ID)
		if e != nil {
			return e
		}
		return tx.exec("CREATE TRIGGER reject_fixture_key BEFORE UPDATE OF host_key_fingerprint ON server BEGIN SELECT RAISE(ABORT,'fixture key write rejected'); END")
	}); e != nil {
		t.Fatal(e)
	}
	err := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		// A prior mutation in this same transaction must roll back as well.
		if e := tx.exec("UPDATE server SET description=? WHERE id=?", "uncommitted fixture change", card.ID); e != nil {
			return e
		}
		return tx.AcceptHostKeyPin(card.ID, card.EndpointRevision, HostKeyPin{}, pin, now.Add(time.Second))
	})
	if err == nil || !strings.Contains(err.Error(), "fixture key write rejected") {
		t.Fatalf("pin write refusal not propagated: %v", err)
	}
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		got, e := tx.InventoryDetail(card.ID)
		if e != nil {
			return e
		}
		if !got.InventoryOnly || got.HostKey != card.HostKey || got.EndpointRevision != card.EndpointRevision || got.Description != card.Description || got.Status != card.Status {
			t.Fatal("failed write partially published")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestInvalidPersistedLocalPinCannotBeProjectedOrChanged(t *testing.T) {
	db := newStore(t)
	now := time.Unix(100, 0).UTC()
	pin := HostKeyPin{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}
	var card InventoryDetail
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		v, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "Invalid stored pin", Host: "record.invalid", Port: 2222}, nil, now)
		if e != nil {
			return e
		}
		card, e = tx.InventoryDetail(v.ID)
		if e != nil {
			return e
		}
		if e = tx.AcceptHostKeyPin(card.ID, card.EndpointRevision, HostKeyPin{}, pin, now); e != nil {
			return e
		}
		card, e = tx.InventoryDetail(v.ID)
		return e
	}); e != nil {
		t.Fatal(e)
	}
	for _, corrupt := range []HostKeyPin{
		{Fingerprint: "invalid", KeyType: pin.KeyType, PinnedAt: stamp(now)},
		{Fingerprint: pin.Fingerprint, KeyType: "invalid", PinnedAt: stamp(now)},
		{Fingerprint: pin.Fingerprint, KeyType: pin.KeyType, PinnedAt: "invalid"},
	} {
		if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
			return tx.exec("UPDATE server SET host_key_fingerprint=?,host_key_type=?,host_key_pinned_at=? WHERE id=?", corrupt.Fingerprint, corrupt.KeyType, corrupt.PinnedAt, card.ID)
		}); e != nil {
			t.Fatal(e)
		}
		if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
			detail, e := tx.InventoryDetail(card.ID)
			if !errors.Is(e, ErrInventoryConflict) || detail.ID != 0 || detail.HostKey != (HostKeyPin{}) || detail.EndpointRevision != "" {
				t.Fatal("invalid persisted pin returned as a usable card")
			}
			target, e := tx.InventoryHostKeyTarget(card.ID)
			if !errors.Is(e, ErrInventoryConflict) || target != (HostKeyTarget{}) {
				t.Fatal("invalid persisted pin supplied an inspection target")
			}
			return tx.AcceptHostKeyPin(card.ID, card.EndpointRevision, card.HostKey, pin, now.Add(time.Second))
		}); !errors.Is(e, ErrInventoryConflict) {
			t.Fatalf("invalid persisted pin accepted: %v", e)
		}
		if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
			var got HostKeyPin
			if e := tx.db.QueryRowContext(tx.ctx, "SELECT host_key_fingerprint,host_key_type,host_key_pinned_at FROM server WHERE id=?", card.ID).Scan(&got.Fingerprint, &got.KeyType, &got.PinnedAt); e != nil {
				return e
			}
			if got != corrupt {
				t.Fatal("refusal silently replaced the persisted pin")
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
	}
}
