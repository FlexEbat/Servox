package store

import (
	"database/sql"
	"errors"
	"strings"
)

// InventoryJumpTopology describes stored catalog relationships, not live
// reachability, forwarding support or permission to connect to either server.
type InventoryJumpTopology struct {
	JumpServerID   *int64 `json:"jump_server_id,string"`
	TopologyState  string `json:"topology_state"`
	DependentCount int    `json:"dependent_count"`
}

// Only the immediate parent's row is needed: any further link is invalid,
// including a link back to this card. Do not follow links recursively.
func (t *AuthTx) InventoryJumpTopology(id int64) (InventoryJumpTopology, error) {
	var v InventoryJumpTopology
	var parentExists, parentHasJump, parentOnline bool
	err := t.db.QueryRowContext(t.ctx, `SELECT s.jump_server_id,p.id IS NOT NULL,
		p.jump_server_id IS NOT NULL,COALESCE(p.status='online',0),
		(SELECT count(*) FROM server d WHERE d.jump_server_id=s.id)
		FROM server s LEFT JOIN server p ON p.id=s.jump_server_id WHERE s.id=?`, id).
		Scan(&v.JumpServerID, &parentExists, &parentHasJump, &parentOnline, &v.DependentCount)
	if errors.Is(err, sql.ErrNoRows) {
		return InventoryJumpTopology{}, ErrInventoryNotFound
	}
	if err != nil {
		return InventoryJumpTopology{}, err
	}
	if v.JumpServerID == nil {
		v.TopologyState = "direct"
		return v, nil
	}
	raw, err := t.Setting("ssh.jump_enabled")
	if err != nil {
		return InventoryJumpTopology{}, err
	}
	switch {
	case strings.Trim(raw, " \t\r\n") != "true":
		// Treat only the JSON boolean true as enabled. The setting is off by default.
		v.TopologyState = "jump_disabled"
	case *v.JumpServerID <= 0 || *v.JumpServerID == id || !parentExists || parentHasJump:
		v.TopologyState = "jump_invalid"
	case !parentOnline:
		v.TopologyState = "jump_unreachable"
	default:
		v.TopologyState = "recorded_valid"
	}
	return v, nil
}

// HasJumpDependents protects all recorded edges, even when jump support is
// disabled or the recorded parent/child is offline or invalid. Call it in the
// same transaction as the proposed deletion.
func (t *AuthTx) HasJumpDependents(id int64) (bool, error) {
	var inUse bool
	err := t.db.QueryRowContext(t.ctx, `SELECT EXISTS(SELECT 1 FROM server d WHERE d.jump_server_id=s.id)
		FROM server s WHERE s.id=?`, id).Scan(&inUse)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrInventoryNotFound
	}
	return inUse, err
}
