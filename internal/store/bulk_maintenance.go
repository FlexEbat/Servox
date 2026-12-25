package store

import (
	"errors"
	"servox/internal/validate"
	"strconv"
	"time"
)

const InventoryMaintenanceBatchMax = 20

// MaintenanceTarget is an explicit current local-card snapshot. It carries
// no connection target or credential and does not authorize network I/O.
type MaintenanceTarget struct {
	ID       int64
	Revision string
}

// SetInventoryMaintenanceBatch uses the caller's single writer transaction.
// Validate every selected record before changing any; never skip a member.
// Any subsequent write or audit failure rolls back the complete batch.
func (t *AuthTx) SetInventoryMaintenanceBatch(targets []MaintenanceTarget, until string, now time.Time) ([]InventoryServer, error) {
	if until != "" {
		canonical, code := validate.Maintenance(&until, now)
		if code != "" || canonical != until {
			return nil, ErrInventoryConflict
		}
	}
	if len(targets) == 0 || len(targets) > InventoryMaintenanceBatchMax {
		return nil, ErrInventoryConflict
	}
	rows := make([]HostKeyTarget, 0, len(targets))
	seen := make(map[int64]bool, len(targets))
	for _, target := range targets {
		_, validID := validate.ParseID(strconv.FormatInt(target.ID, 10))
		if !validID || seen[target.ID] || !validate.EndpointRevision(target.Revision) {
			return nil, ErrInventoryConflict
		}
		seen[target.ID] = true
		row, e := t.InventoryHostKeyTarget(target.ID)
		if errors.Is(e, ErrInventoryNotFound) {
			return nil, ErrInventoryConflict
		}
		if e != nil {
			return nil, e
		}
		if row.Revision != target.Revision {
			return nil, ErrInventoryConflict
		}
		rows = append(rows, row)
	}
	out := make([]InventoryServer, 0, len(targets))
	for i, target := range targets {
		v, e := t.setInventoryMaintenance(target.ID, rows[i], until, now)
		if e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, nil
}
