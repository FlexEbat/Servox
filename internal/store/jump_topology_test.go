package store

import (
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	"servox/internal/validate"
)

func jumpCard(t *testing.T, tx *AuthTx, name string) int64 {
	t.Helper()
	v, err := tx.SaveInventoryServer(0, validate.ServerInput{Name: name, Host: "record.invalid", Port: 22}, nil, time.Unix(1, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	return v.ID
}

func wantJump(t *testing.T, tx *AuthTx, id, parent int64, state string, dependents int) {
	t.Helper()
	got, err := tx.InventoryJumpTopology(id)
	if err != nil || got.TopologyState != state || got.DependentCount != dependents {
		t.Fatalf("card %d: topology %v, error %v; want state %q and %d direct dependents", id, got, err, state, dependents)
	}
	if parent == 0 && got.JumpServerID != nil || parent != 0 && (got.JumpServerID == nil || *got.JumpServerID != parent) {
		t.Fatalf("card %d: unexpected recorded jump reference; want %d", id, parent)
	}
	inUse, err := tx.HasJumpDependents(id)
	if err != nil || inUse != (dependents > 0) {
		t.Fatalf("card %d: has dependents %v, error %v; want count %d", id, inUse, err, dependents)
	}
}

func TestInventoryJumpTopologyUsesRecordedOneHopOnly(t *testing.T) {
	s := newStore(t)
	err := s.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		child := jumpCard(t, tx, "Child")
		parent := jumpCard(t, tx, "Parent")
		other := jumpCard(t, tx, "Other")

		wantJump(t, tx, child, 0, "direct", 0)
		if err := tx.exec("UPDATE server SET jump_server_id=? WHERE id IN (?,?)", parent, child, other); err != nil {
			return err
		}
		if err := tx.exec("UPDATE server SET status='online' WHERE id=?", parent); err != nil {
			return err
		}
		wantJump(t, tx, child, parent, "jump_disabled", 0)
		wantJump(t, tx, parent, 0, "direct", 2)
		for _, raw := range []string{"false", `"true"`, "null", "1", "[true]"} {
			if err := tx.SetSettingJSON("ssh.jump_enabled", json.RawMessage(raw)); err != nil {
				return err
			}
			wantJump(t, tx, child, parent, "jump_disabled", 0)
		}
		if err := tx.SetSettingJSON("ssh.jump_enabled", json.RawMessage("  true\n")); err != nil {
			return err
		}
		wantJump(t, tx, child, parent, "recorded_valid", 0)

		value, err := tx.InventoryJumpTopology(child)
		if err != nil {
			return err
		}
		data, err := json.Marshal(value)
		if err != nil {
			return err
		}
		var wire map[string]any
		if err := json.Unmarshal(data, &wire); err != nil {
			return err
		}
		if len(wire) != 3 || wire["jump_server_id"] != strconv.FormatInt(parent, 10) || wire["topology_state"] != "recorded_valid" || wire["dependent_count"] != float64(0) {
			t.Fatalf("unexpected projected fields or ID encoding: %s", data)
		}

		for _, status := range []string{"unknown", "offline", "error", "auth_failed", "host_key_mismatch", "provisioning"} {
			if err := tx.exec("UPDATE server SET status=? WHERE id=?", status, parent); err != nil {
				return err
			}
			wantJump(t, tx, child, parent, "jump_unreachable", 0)
			wantJump(t, tx, parent, 0, "direct", 2)
		}
		// Reading this projection cannot rewrite the recorded status of a child.
		var status string
		if err := tx.db.QueryRowContext(tx.ctx, "SELECT status FROM server WHERE id=?", child).Scan(&status); err != nil {
			return err
		}
		if status != "unknown" {
			t.Fatalf("projection changed recorded child status: %q", status)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestInventoryJumpTopologyRejectsBrokenReferences(t *testing.T) {
	s := newStore(t)
	err := s.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		child := jumpCard(t, tx, "Child")
		parent := jumpCard(t, tx, "Parent")
		third := jumpCard(t, tx, "Third")
		if err := tx.SetSettingJSON("ssh.jump_enabled", json.RawMessage("true")); err != nil {
			return err
		}
		if err := tx.exec("UPDATE server SET status='online',jump_server_id=id WHERE id=?", child); err != nil {
			return err
		}
		wantJump(t, tx, child, child, "jump_invalid", 1)
		if err := tx.exec("UPDATE server SET jump_server_id=? WHERE id=?", parent, child); err != nil {
			return err
		}
		// It is enough to inspect the immediate parent's link. Never walk or follow it.
		for _, link := range []int64{child, third, parent} {
			if err := tx.exec("UPDATE server SET status='online',jump_server_id=? WHERE id=?", link, parent); err != nil {
				return err
			}
			incoming := 0
			if link == child {
				incoming = 1
			}
			wantJump(t, tx, child, parent, "jump_invalid", incoming)
		}
		if err := tx.exec("PRAGMA defer_foreign_keys=ON"); err != nil {
			return err
		}
		if err := tx.exec("UPDATE server SET jump_server_id=999 WHERE id=?", child); err != nil {
			return err
		}
		wantJump(t, tx, child, 999, "jump_invalid", 0)
		// Restore the synthetic dangling edge before commit.
		return tx.exec("UPDATE server SET jump_server_id=NULL WHERE id=?", child)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestInventoryJumpTopologyFailsClosedOnStorageErrors(t *testing.T) {
	s := newStore(t)
	err := s.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		if got, err := tx.InventoryJumpTopology(987); !errors.Is(err, ErrInventoryNotFound) || got != (InventoryJumpTopology{}) {
			t.Fatalf("unknown card: %v, %v", got, err)
		}
		if inUse, err := tx.HasJumpDependents(987); !errors.Is(err, ErrInventoryNotFound) || inUse {
			t.Fatalf("unknown dependency guard: %t, %v", inUse, err)
		}
		child, parent := jumpCard(t, tx, "Child"), jumpCard(t, tx, "Parent")
		if err := tx.exec("UPDATE server SET jump_server_id=? WHERE id=?", parent, child); err != nil {
			return err
		}
		if err := tx.exec("DROP TABLE setting"); err != nil {
			return err
		}
		if got, err := tx.InventoryJumpTopology(child); err == nil || got != (InventoryJumpTopology{}) {
			t.Fatalf("unavailable policy returned a topology: %v, %v", got, err)
		}
		if err := tx.exec("UPDATE server SET jump_server_id=NULL WHERE id=?", child); err != nil {
			return err
		}
		if err := tx.exec("DROP TABLE server"); err != nil {
			return err
		}
		if _, err := tx.InventoryJumpTopology(child); err == nil || errors.Is(err, ErrInventoryNotFound) {
			t.Fatalf("table failure masked as missing card: %v", err)
		}
		if inUse, err := tx.HasJumpDependents(parent); err == nil || errors.Is(err, ErrInventoryNotFound) || inUse {
			t.Fatalf("table failure masked by deletion guard: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestInventoryJumpDependencyBlocksForget(t *testing.T) {
	db := newStore(t)
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		parent := jumpCard(t, tx, "Parent")
		child := jumpCard(t, tx, "Child")
		if err := tx.exec("UPDATE server SET jump_server_id=? WHERE id=?", parent, child); err != nil {
			return err
		}
		if err := tx.ForgetInventoryServer(parent, "Wrong"); !errors.Is(err, ErrInventoryConfirmation) {
			t.Fatal("requires exact current name")
		}
		if err := tx.ForgetInventoryServer(parent, "Parent"); !errors.Is(err, ErrInventoryJumpInUse) {
			t.Fatal("stored dependent was ignored", err)
		}
		detail, err := tx.InventoryDetail(parent)
		if err != nil || detail.JumpTopology.DependentCount != 1 {
			t.Fatal("missing recorded topology")
		}
		return err
	}); e != nil {
		t.Fatal(e)
	}
}
