package store

import (
	"errors"
	"servox/internal/validate"
	"testing"
	"time"
)

func TestHostKeyPinAtomicPublicationAndGuardedStatus(t *testing.T) {
	db := newStore(t)
	const digest = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	pin := HostKeyPin{Fingerprint: digest, KeyType: "ssh-ed25519"}
	var card InventoryDetail
	now := time.Now()
	e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		v, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "Pinned", Host: "127.0.0.1", Port: 2222}, nil, now)
		if e != nil {
			return e
		}
		card, e = tx.InventoryDetail(v.ID)
		if e != nil {
			return e
		}
		return tx.exec("CREATE TRIGGER reject_test_pin BEFORE UPDATE ON meta WHEN new.value='v2' BEGIN SELECT RAISE(ABORT,'synthetic failure'); END")
	})
	if e != nil {
		t.Fatal(e)
	}
	e = db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		return tx.AcceptHostKeyPin(card.ID, card.EndpointRevision, HostKeyPin{}, pin, now)
	})
	if e == nil {
		t.Fatal("failed marker publication committed")
	}
	e = db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		v, e := tx.InventoryDetail(card.ID)
		if e != nil || v.HostKey != (HostKeyPin{}) || v.EndpointRevision != card.EndpointRevision || !v.InventoryOnly {
			t.Fatal("failed pin partially published")
		}
		if e = tx.exec("DROP TRIGGER reject_test_pin"); e != nil {
			return e
		}
		if e = tx.AcceptHostKeyPin(card.ID, card.EndpointRevision, HostKeyPin{}, pin, now); e != nil {
			return e
		}
		v, e = tx.InventoryDetail(card.ID)
		if e != nil {
			return e
		}
		if v.EndpointRevision == card.EndpointRevision || v.HostKey.Fingerprint != digest {
			t.Fatal("pin not bound to revision")
		}
		if e = tx.AcceptHostKeyPin(card.ID, card.EndpointRevision, HostKeyPin{}, pin, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("stale pin accepted")
		}
		if _, e = tx.ObserveHostKey(card.ID, card.EndpointRevision, digest, "ssh-ed25519"); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("stale proof accepted")
		}
		if _, e = tx.ObserveHostKey(card.ID, v.EndpointRevision, "invalid", "ssh-ed25519"); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("invalid proof accepted")
		}
		if _, e = tx.FlagHostKeyMismatch(card.ID, v.EndpointRevision); e != nil {
			return e
		}
		if e = tx.RecordDNSOffline(card.ID, v.EndpointRevision); e != nil {
			return e
		}
		got, e := tx.InventoryDetail(card.ID)
		if e != nil || got.Status != "host_key_mismatch" {
			t.Fatal("DNS failure erased mismatch")
		}
		if _, e = tx.ObserveHostKey(card.ID, v.EndpointRevision, digest, "ssh-ed25519"); e != nil {
			return e
		}
		got, e = tx.InventoryDetail(card.ID)
		if e != nil || got.Status != "unknown" {
			t.Fatal("matching proof did not restore unknown")
		}
		return tx.ForgetInventoryServer(card.ID, "Pinned")
	})
	if e != nil {
		t.Fatal(e)
	}
}

func TestHostKeyListRejectsInvalidProofShape(t *testing.T) {
	db := newStore(t)
	e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		v, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "Fixture", Host: "127.0.0.1", Port: 2222}, nil, time.Now())
		if e != nil {
			return e
		}
		rec, e := tx.InventoryDetail(v.ID)
		if e != nil {
			return e
		}
		proof := HostKeyPin{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}
		for _, list := range [][]HostKeyPin{nil, make([]HostKeyPin, 6), {proof, proof}} {
			if changed, e := tx.ObserveHostKeys(v.ID, rec.EndpointRevision, list); changed || !errors.Is(e, ErrInventoryConflict) {
				t.Fatal("invalid proof shape accepted")
			}
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
}
