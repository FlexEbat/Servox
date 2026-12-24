package store

import (
	"database/sql"
	"errors"
	"servox/internal/validate"
)

type RecordedFacts struct {
	OSID      string `json:"os_id"`
	OSVersion string `json:"os_version"`
	Kernel    string `json:"kernel"`
	Arch      string `json:"arch"`
}
type InventoryDetail struct {
	InventoryServer
	RecordedFacts RecordedFacts `json:"recorded_facts"`
}

// Only the detail route reads the narrow historical fields. Raw diagnostics,
// credential data and live connectivity never belong to this projection.
func (t *AuthTx) InventoryDetail(id int64) (InventoryDetail, error) {
	var v InventoryDetail
	rec, e := scanInventoryRow(t.db.QueryRowContext(t.ctx, inventoryDetailColumns+" WHERE s.id=?", id), &v.RecordedFacts)
	if e != nil {
		return InventoryDetail{}, e
	}
	v.InventoryServer = rec
	v.RecordedFacts.OSID = validate.RecordedFact("os_id", v.RecordedFacts.OSID)
	v.RecordedFacts.OSVersion = validate.RecordedFact("os_version", v.RecordedFacts.OSVersion)
	v.RecordedFacts.Kernel = validate.RecordedFact("kernel", v.RecordedFacts.Kernel)
	v.RecordedFacts.Arch = validate.RecordedFact("arch", v.RecordedFacts.Arch)
	return v, nil
}

// Unlike the display projection, return the original address; stripping a
// hidden character must never turn a stored invalid host into a dial target.
func (t *AuthTx) InventoryHostKeyTarget(id int64) (string, int, error) {
	var host string
	var port int
	var local bool
	e := t.db.QueryRowContext(t.ctx, "SELECT s.host,s.port,("+localInventoryRow+") FROM server s WHERE s.id=?", id).Scan(&host, &port, &local)
	if errors.Is(e, sql.ErrNoRows) {
		return "", 0, ErrInventoryNotFound
	}
	if e != nil {
		return "", 0, e
	}
	if !local {
		return "", 0, ErrInventoryConflict
	}
	return host, port, nil
}
