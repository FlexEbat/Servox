package store

import (
	"errors"
	"testing"
	"time"
)

func TestServiceCandidateKnownLegacyStorageBoundary(t *testing.T) {
	_, main, metrics, key := legacyV1Fixture(t, true)
	db := &Store{main: main, metrics: metrics, mainVersion: historicalSchemaVersion}
	var originalCheck string
	if e := main.QueryRow(readCheck).Scan(&originalCheck); e != nil {
		t.Fatal(e)
	}
	now := time.Unix(100, 0).UTC()
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		card := pinnedKeyCard(t, tx, "Historical local draft", now)
		draft, e := tx.IssueServiceKeyDraft(card.ID, card.EndpointRevision, card.Name, key, now)
		if e != nil {
			return e
		}
		if draft.State != "local_only" {
			t.Fatal("v1 current draft unavailable")
		}
		want := CandidateExpectation{Revision: draft.EndpointRevision, Name: card.Name, CurrentFingerprint: draft.Fingerprint}
		if _, e = tx.ServiceCandidate(card.ID, "", now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("v1 exposed candidate projection", e)
		}
		if e = tx.IssueServiceCandidate(card.ID, want, key, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("v1 accepted new candidate", e)
		}
		if _, e = tx.FlagHostKeyMismatch(card.ID, draft.EndpointRevision); e != nil {
			return e
		}
		row, e := tx.InventoryHostKeyTarget(card.ID)
		if e != nil {
			return e
		}
		if row.Status != "host_key_mismatch" {
			t.Fatal("v1 mismatch not recorded")
		}
		if _, e = tx.ObserveHostKey(card.ID, draft.EndpointRevision, card.HostKey.Fingerprint, card.HostKey.KeyType); e != nil {
			return e
		}
		blank, e := tx.DiscardServiceKeyDraft(card.ID, draft.EndpointRevision, card.Name, draft.Fingerprint, now)
		if e != nil {
			return e
		}
		if blank.State != "absent" {
			t.Fatal("v1 draft discard unavailable")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	version, e := readVersion(main)
	if e != nil || version != historicalSchemaVersion {
		t.Fatal("legacy storage version changed", version, e)
	}
	var count int
	if e = main.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name='server_credential_candidate'").Scan(&count); e != nil || count != 0 {
		t.Fatal("legacy operations created candidate schema", count, e)
	}
	var storedCheck string
	if e = main.QueryRow(readCheck).Scan(&storedCheck); e != nil || storedCheck != originalCheck {
		t.Fatal("legacy key check changed", e)
	}
	if _, ok := key.ReadCheck(storedCheck); !ok {
		t.Fatal("legacy key check no longer authenticates")
	}
}

func TestServiceCandidateMissingOrUnknownSchemaNeverFallsBack(t *testing.T) {
	db, key, now := newStore(t), fixtureKey(t), time.Unix(100, 0).UTC()
	var card, blank InventoryDetail
	var current ServiceKeyDraft
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		card = pinnedKeyCard(t, tx, "Current local", now)
		blank = pinnedKeyCard(t, tx, "Ungenerated local", now)
		var e error
		current, e = tx.IssueServiceKeyDraft(card.ID, card.EndpointRevision, card.Name, key, now)
		if e != nil {
			return e
		}
		return tx.exec("DROP TABLE server_credential_candidate")
	}); e != nil {
		t.Fatal(e)
	}
	for _, run := range []func(*AuthTx) error{
		func(tx *AuthTx) error {
			_, e := tx.IssueServiceKeyDraft(blank.ID, blank.EndpointRevision, blank.Name, key, now)
			return e
		},
		func(tx *AuthTx) error {
			_, e := tx.DiscardServiceKeyDraft(card.ID, current.EndpointRevision, card.Name, current.Fingerprint, now)
			return e
		},
		func(tx *AuthTx) error { _, e := tx.ServiceCandidate(card.ID, "", now); return e },
		func(tx *AuthTx) error { _, e := tx.FlagHostKeyMismatch(card.ID, current.EndpointRevision); return e },
	} {
		if e := db.AuthTransaction(t.Context(), run); e == nil {
			t.Fatal("v2 missing table silently treated as legacy")
		}
	}
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		d, e := tx.ServiceKeyDraft(card.ID)
		if e != nil {
			return e
		}
		b, e := tx.ServiceKeyDraft(blank.ID)
		if e != nil {
			return e
		}
		r, e := tx.InventoryHostKeyTarget(card.ID)
		if e != nil {
			return e
		}
		if d.Fingerprint != current.Fingerprint || d.EndpointRevision != current.EndpointRevision || b.State != "absent" || r.Status != card.Status {
			t.Fatal("broken v2 partially changed local state")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	unknown := &Store{main: db.main, mainVersion: 0}
	if e := unknown.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		if _, e := tx.ServiceKeyDraft(card.ID); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("unknown version current projection", e)
		}
		if _, e := tx.ServiceCandidate(card.ID, "", now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("unknown version candidate projection", e)
		}
		if e := tx.ClearCandidateProof(card.ID); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("unknown version candidate cleanup", e)
		}
		if _, e := tx.insertServiceKeyDraft(blank.ID, "fixture public", "fixture sealed", stamp(now)); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("unknown version current write", e)
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}
