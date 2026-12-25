package store

import (
	"errors"
	"fmt"
	"servox/internal/validate"
	"testing"
	"time"
)

func TestInventoryBulkMaintenanceStoreBoundsAndRollback(t *testing.T) {
	db := newStore(t)
	now := time.Now().UTC()
	deadline := now.Add(time.Hour).Format(time.RFC3339Nano)
	targets := make([]MaintenanceTarget, 0, InventoryMaintenanceBatchMax)
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		for i := range InventoryMaintenanceBatchMax {
			v, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: fmt.Sprintf("Fixture %d", i), Host: "127.0.0.1", Port: 2222}, nil, now)
			if e != nil {
				return e
			}
			row, e := tx.InventoryHostKeyTarget(v.ID)
			if e != nil {
				return e
			}
			targets = append(targets, MaintenanceTarget{v.ID, row.Revision})
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	snapshot := func(tx *AuthTx, review []MaintenanceTarget, want *string) error {
		t.Helper()
		for _, x := range review {
			v, e := tx.InventoryDetail(x.ID)
			if e != nil {
				return e
			}
			if v.EndpointRevision != x.Revision || (want == nil && v.MaintenanceUntil != nil) || (want != nil && (v.MaintenanceUntil == nil || *v.MaintenanceUntil != *want)) {
				t.Fatal("unexpected partial write")
			}
		}
		return nil
	}
	for _, bad := range []string{"invalid", now.Add(-time.Hour).Format(time.RFC3339Nano), now.Add(time.Hour).In(time.FixedZone("fixture", 3600)).Format(time.RFC3339Nano)} {
		e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error { _, e := tx.SetInventoryMaintenanceBatch(targets, bad, now); return e })
		if !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("invalid direct deadline accepted", e)
		}
	}
	for _, input := range [][]MaintenanceTarget{
		nil, append(append([]MaintenanceTarget{}, targets...), targets[0]),
		{targets[0], targets[0]},
		{{ID: 0, Revision: targets[0].Revision}},
		{{ID: 1000000000000000, Revision: targets[0].Revision}},
		{{ID: targets[0].ID, Revision: "invalid"}},
		{targets[0], {ID: 999, Revision: targets[1].Revision}},
		{targets[0], {ID: targets[1].ID, Revision: targets[0].Revision}},
	} {
		e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
			_, e := tx.SetInventoryMaintenanceBatch(input, deadline, now)
			return e
		})
		if !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("invalid batch accepted", e)
		}
	}
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		if e := snapshot(tx, targets, nil); e != nil {
			return e
		}
		return tx.exec("CREATE TRIGGER refusal BEFORE UPDATE OF maintenance_until ON server WHEN OLD.id=2 BEGIN SELECT RAISE(ABORT,'fixture refusal'); END")
	}); e != nil {
		t.Fatal(e)
	}
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		_, e := tx.SetInventoryMaintenanceBatch(targets, deadline, now)
		return e
	}); e == nil {
		t.Fatal("second update failure was ignored")
	}
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		if e := snapshot(tx, targets, nil); e != nil {
			return e
		}
		if e := tx.exec("DROP TRIGGER refusal"); e != nil {
			return e
		}
		if e := tx.SetMeta("inventory.card.2", "legacy"); e != nil {
			return e
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		_, e := tx.SetInventoryMaintenanceBatch(targets, deadline, now)
		return e
	}); !errors.Is(e, ErrInventoryConflict) {
		t.Fatal("managed target accepted", e)
	}
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		if e := tx.SetMeta("inventory.card.2", "v1"); e != nil {
			return e
		}
		if e := snapshot(tx, targets, nil); e != nil {
			return e
		}
		items, e := tx.SetInventoryMaintenanceBatch(targets, deadline, now)
		if e != nil || len(items) != InventoryMaintenanceBatchMax {
			t.Fatal("maximum valid batch rejected", e)
		}
		for i, v := range items {
			next, e := tx.InventoryHostKeyTarget(v.ID)
			if e != nil || next.Revision == targets[i].Revision {
				t.Fatal("revision not advanced", e)
			}
			targets[i].Revision = next.Revision
		}
		if e = snapshot(tx, targets, &deadline); e != nil {
			return e
		}
		items, e = tx.SetInventoryMaintenanceBatch(targets, "", now)
		if e != nil || len(items) != InventoryMaintenanceBatchMax {
			t.Fatal("clear batch rejected", e)
		}
		for _, v := range items {
			if v.MaintenanceUntil != nil {
				t.Fatal("clear not applied")
			}
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}
