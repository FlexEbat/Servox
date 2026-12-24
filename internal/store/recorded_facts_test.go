package store

import (
	"errors"
	"testing"
	"time"

	"servox/internal/validate"
)

func TestInventoryRecordedFactsAndExactTarget(t *testing.T) {
	db := newStore(t)
	e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		rec, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "Local fixture", Host: "127.0.0.1", Port: 2222}, nil, time.Now())
		if e != nil {
			return e
		}
		target, e := tx.InventoryHostKeyTarget(rec.ID)
		if e != nil || target.Host != "127.0.0.1" || target.Port != 2222 || !validate.EndpointRevision(target.Revision) {
			t.Fatal("local exact target", e)
		}
		got, e := tx.InventoryDetail(rec.ID)
		if e != nil || got.RecordedFacts != (RecordedFacts{}) || got.EndpointRevision != target.Revision {
			t.Fatal("detail must describe the same committed target", e)
		}
		old := target.Revision
		rec, e = tx.SaveInventoryServer(rec.ID, validate.ServerInput{Name: rec.Name, Host: rec.Host, Port: 2223}, nil, time.Now())
		if e != nil {
			return e
		}
		target, e = tx.InventoryHostKeyTarget(rec.ID)
		if e != nil || target.Port != 2223 || target.Revision == old {
			t.Fatal("changing endpoint kept old revision", e)
		}
		got, e = tx.InventoryDetail(rec.ID)
		if e != nil || got.EndpointRevision != target.Revision {
			t.Fatal("endpoint revision is not stable", e)
		}

		if e = tx.exec("UPDATE server SET os_id=?,os_version=?,kernel=?,arch=?,last_error=? WHERE id=?", "de\x1b[31mbian\x1b[0m", "12.5\n", "6.1.0-18-amd64\x1b]0;title\x07", "x86_64\u202e", "fixture-peer-private-content", rec.ID); e != nil {
			return e
		}
		got, e = tx.InventoryDetail(rec.ID)
		if e != nil || got.EndpointRevision != "" || got.RecordedFacts != (RecordedFacts{OSID: "debian", OSVersion: "12.5", Kernel: "6.1.0-18-amd64", Arch: "x86_64"}) {
			t.Fatal("historical projection unsafe", e)
		}
		if _, e = tx.InventoryHostKeyTarget(rec.ID); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("managed row inspectable", e)
		}
		if _, e = tx.InventoryHostKeyTarget(987); !errors.Is(e, ErrInventoryNotFound) {
			t.Fatal("nonexistent target", e)
		}
		if _, e = tx.InventoryDetail(987); !errors.Is(e, ErrInventoryNotFound) {
			t.Fatal("nonexistent facts", e)
		}
		// Raw target must never be sanitized into a different dialable address.
		if e = tx.exec("UPDATE server SET os_id='',os_version='',kernel='',arch='',last_error='',host=? WHERE id=?", "127.0.0.\u202e1", rec.ID); e != nil {
			return e
		}
		if target, e := tx.InventoryHostKeyTarget(rec.ID); e != nil || target.Host != "127.0.0.\u202e1" {
			t.Fatal("target changed", e)
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
}
func TestInventoryFactsBrokenProjection(t *testing.T) {
	db := newStore(t)
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		// A malformed database cannot silently turn into valid facts or a target.
		if e := tx.exec("DROP TABLE server"); e != nil {
			return e
		}
		if _, e := tx.InventoryDetail(1); e == nil {
			t.Error("missing facts storage not reported")
		}
		if _, e := tx.InventoryHostKeyTarget(1); e == nil {
			t.Error("missing target storage not reported")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}
