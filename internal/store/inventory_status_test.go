package store

import (
	"errors"
	"servox/internal/validate"
	"testing"
	"time"
)

func TestInventoryLocalObservationTable(t *testing.T) {
	unknown := localState{status: "unknown"}
	offline := localState{status: "offline", failure: "dns_unreachable"}
	legacy := localState{status: "offline"}
	mismatch := localState{"host_key_mismatch", "host_key_mismatch"}
	for _, tc := range []struct {
		name   string
		before localState
		event  localObservation
		after  localState
	}{
		{"dns records offline", unknown, dnsUnavailable, offline},
		{"dns preserves mismatch", mismatch, dnsUnavailable, mismatch},
		{"complete proof clears dns", offline, identityMatched, unknown},
		{"complete proof preserves historical offline", legacy, identityMatched, legacy},
		{"mismatch overrides offline", offline, identityMismatch, mismatch},
		{"matching restores unknown", mismatch, identityMatched, unknown},
		{"success clears mismatch", mismatch, accessAccepted, unknown},
		{"success does not claim online", unknown, accessAccepted, unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := nextLocalState(tc.before, tc.event); got != tc.after {
				t.Fatalf("unexpected transition: got %+v, want %+v", got, tc.after)
			}
		})
	}
}

func TestInventoryAccessObservationGuardsAndCleanup(t *testing.T) {
	db := newStore(t)
	now := time.Now()
	pin := HostKeyPin{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}
	next := HostKeyPin{Fingerprint: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA", KeyType: "ssh-ed25519"}
	var id int64
	e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		card, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "fixture", Host: "127.0.0.1", Port: 2222}, nil, now)
		if e != nil {
			return e
		}
		id = card.ID
		row, e := tx.InventoryHostKeyTarget(id)
		if e != nil {
			return e
		}
		if e = tx.RecordAccessOutcome(id, row.Revision, false, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("unpinned check accepted", e)
		}
		if e = tx.AcceptHostKeyPin(id, row.Revision, HostKeyPin{}, pin, now); e != nil {
			return e
		}
		row, e = tx.InventoryHostKeyTarget(id)
		if e != nil {
			return e
		}
		if e = tx.RecordAccessOutcome(id+1, row.Revision, false, now); !errors.Is(e, ErrInventoryNotFound) {
			t.Fatal("missing card accepted", e)
		}
		if e = tx.RecordAccessOutcome(id, "stale", false, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("stale observation accepted", e)
		}
		if e = tx.RecordAccessOutcome(id, row.Revision, false, time.Time{}); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("zero time accepted", e)
		}
		if e = tx.RecordAccessOutcome(id, row.Revision, false, now); e != nil {
			return e
		}
		doc, e := tx.InventoryDetail(id)
		if e != nil || doc.LastAccessCheck != (AccessObservation{"unconfirmed", stamp(now)}) || doc.Status != "unknown" {
			t.Fatal("unconfirmed false status", e)
		}
		if changed, e := tx.ObserveHostKeys(id, row.Revision, []HostKeyPin{next}); e != nil || !changed {
			t.Fatal("mismatch not recorded", e)
		}
		if changed, e := tx.ObserveHostKeys(id, row.Revision, []HostKeyPin{next}); e != nil || changed {
			t.Fatal("repeat produced duplicate transition", e)
		}
		if e = tx.RecordAccessOutcome(id, row.Revision, false, now); e != nil {
			return e
		}
		if e = tx.RecordDNSOffline(id, row.Revision); e != nil {
			return e
		}
		doc, e = tx.InventoryDetail(id)
		if e != nil || doc.Status != "host_key_mismatch" {
			t.Fatal("DNS or unconfirmed erased mismatch", e)
		}
		if e = tx.AcceptHostKeyPin(id, row.Revision, pin, pin, now); e != nil {
			return e
		}
		doc, e = tx.InventoryDetail(id)
		if e != nil || doc.LastAccessCheck.State != "unconfirmed" || doc.Status != "unknown" {
			t.Fatal("same-pin reconfirmation cleared observation", e)
		}
		if e = tx.AcceptHostKeyPin(id, doc.EndpointRevision, pin, next, now); e != nil {
			return e
		}
		doc, e = tx.InventoryDetail(id)
		if e != nil || doc.Status != "unknown" || doc.LastAccessCheck != (AccessObservation{}) {
			t.Fatal("distinct pin retains stale observation", e)
		}
		revision := doc.EndpointRevision
		for _, invalid := range []string{"", "verified", "verified:2026-02-31T12:00:00.000000000Z", "verified:2026-01-01T00:00:00Z", "bad:" + stamp(now)} {
			if e = tx.SetMeta(accessObservationMarker(id), invalid); e != nil {
				return e
			}
			got, e := tx.InventoryDetail(id)
			if e != nil || got.InventoryOnly || got.EndpointRevision != "" || got.LastAccessCheck != (AccessObservation{}) {
				t.Fatal("invalid marker details not read-only", invalid, e)
			}
			rows, _, e := tx.InventoryServers(InventoryFilter{}, Page{Limit: 10})
			if e != nil || len(rows) != 1 || rows[0].InventoryOnly {
				t.Fatal("invalid marker list not read-only", invalid, e)
			}
			if _, e = tx.InventoryHostKeyTarget(id); !errors.Is(e, ErrInventoryConflict) {
				t.Fatal("invalid marker target accepted", invalid, e)
			}
			if e = tx.ForgetInventoryServer(id, "fixture"); !errors.Is(e, ErrInventoryConflict) {
				t.Fatal("invalid marker removed", invalid, e)
			}
		}
		for _, invalid := range []any{nil, 2, []byte("verified:" + stamp(now))} {
			var valid int
			if e = tx.db.QueryRowContext(tx.ctx, "SELECT servox_access_observation_valid(?)", invalid).Scan(&valid); e != nil || valid != 0 {
				t.Fatal("malformed type accepted", e)
			}
		}
		if e = tx.exec("DELETE FROM meta WHERE key=?", accessObservationMarker(id)); e != nil {
			return e
		}
		if e = tx.RecordAccessOutcome(id, revision, false, now); e != nil {
			return e
		}
		return tx.ForgetInventoryServer(id, "fixture")
	})
	if e != nil {
		t.Fatal(e)
	}
	if _, found, e := db.GetMeta(t.Context(), accessObservationMarker(id)); e != nil || found {
		t.Fatal("forget left access observation", e)
	}
}

func TestInventoryAccessObservationWriteRollback(t *testing.T) {
	for _, path := range []string{"marker", "status", "replace"} {
		t.Run(path, func(t *testing.T) {
			db := newStore(t)
			pin := HostKeyPin{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}
			now := time.Now()
			var row HostKeyTarget
			var id int64
			if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				card, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "fixture", Host: "127.0.0.1", Port: 2222}, nil, now)
				if e != nil {
					return e
				}
				id = card.ID
				row, e = tx.InventoryHostKeyTarget(id)
				if e != nil {
					return e
				}
				if e = tx.AcceptHostKeyPin(id, row.Revision, HostKeyPin{}, pin, now); e != nil {
					return e
				}
				row, e = tx.InventoryHostKeyTarget(id)
				if e != nil {
					return e
				}
				if e = tx.RecordAccessOutcome(id, row.Revision, false, now); e != nil {
					return e
				}
				if _, e = tx.FlagHostKeyMismatch(id, row.Revision); e != nil {
					return e
				}
				switch path {
				case "marker":
					return tx.exec("CREATE TRIGGER refusal BEFORE UPDATE ON meta WHEN new.key GLOB 'inventory.access.*' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END")
				case "status":
					return tx.exec("CREATE TRIGGER refusal BEFORE UPDATE OF status ON server BEGIN SELECT RAISE(ABORT,'fixture refusal'); END")
				default:
					return tx.exec("CREATE TRIGGER refusal BEFORE DELETE ON meta WHEN old.key GLOB 'inventory.access.*' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END")
				}
			}); e != nil {
				t.Fatal(e)
			}
			e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				if path == "replace" {
					return tx.AcceptHostKeyPin(id, row.Revision, pin, HostKeyPin{Fingerprint: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA", KeyType: "ssh-ed25519"}, now)
				}
				return tx.RecordAccessOutcome(id, row.Revision, true, now)
			})
			if e == nil {
				t.Fatal("fault did not roll back")
			}
			if e = db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				got, e := tx.InventoryDetail(id)
				if e != nil || got.Status != "host_key_mismatch" || got.LastAccessCheck != (AccessObservation{"unconfirmed", stamp(now)}) || got.EndpointRevision != row.Revision {
					t.Fatal("partial state escaped rollback", e)
				}
				return e
			}); e != nil {
				t.Fatal(e)
			}
		})
	}
}
