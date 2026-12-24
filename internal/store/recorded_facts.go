package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"servox/internal/validate"
	"strconv"
	"strings"
)

type RecordedFacts struct {
	OSID      string `json:"os_id"`
	OSVersion string `json:"os_version"`
	Kernel    string `json:"kernel"`
	Arch      string `json:"arch"`
}
type InventoryDetail struct {
	InventoryServer
	RecordedFacts    RecordedFacts `json:"recorded_facts"`
	EndpointRevision string        `json:"endpoint_revision"`
}

// Only the detail route reads the narrow historical fields. Raw diagnostics,
// credential data and live connectivity never belong to this projection.
func (t *AuthTx) InventoryDetail(id int64) (InventoryDetail, error) {
	var v InventoryDetail
	rec, e := scanInventoryRow(t.db.QueryRowContext(t.ctx, inventoryDetailColumns+" WHERE s.id=?", id), &v)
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

// endpointRevision binds an inspection to the exact committed record snapshot.
// Quote string fields before concatenation so an embedded separator cannot
// collide with another field. The digest is an opaque precondition, not a credential.
func endpointRevision(id int64, name, host string, port int, created, updated string) string {
	content := strings.Join([]string{strconv.FormatInt(id, 10), strconv.Quote(name), strconv.Quote(host), strconv.Itoa(port), strconv.Quote(created), strconv.Quote(updated)}, "\n")
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

type HostKeyTarget struct {
	Host     string
	Port     int
	Revision string
}

// Unlike the display projection, return the original address; stripping a
// hidden character must never turn a stored invalid host into a dial target.
func (t *AuthTx) InventoryHostKeyTarget(id int64) (HostKeyTarget, error) {
	var v HostKeyTarget
	var name, created, updated string
	var local bool
	e := t.db.QueryRowContext(t.ctx, "SELECT s.name,s.host,s.port,s.created_at,s.updated_at,("+localInventoryRow+") FROM server s WHERE s.id=?", id).Scan(&name, &v.Host, &v.Port, &created, &updated, &local)
	if errors.Is(e, sql.ErrNoRows) {
		return HostKeyTarget{}, ErrInventoryNotFound
	}
	if e != nil {
		return HostKeyTarget{}, e
	}
	if !local {
		return HostKeyTarget{}, ErrInventoryConflict
	}
	v.Revision = endpointRevision(id, name, v.Host, v.Port, created, updated)
	return v, nil
}
