package store

import (
	"encoding/json"
	"servox/internal/validate"
	"strconv"
	"time"
)

// FactsResult describes a committed, time-stamped observation, not an online state.
type FactsResult struct {
	RecordedFacts validate.HostFacts `json:"recorded_facts"`
	At            string             `json:"recorded_facts_at"`
}
type localFacts struct {
	Binding string `json:"binding"`
	FactsResult
}

func factsMarker(id int64) string { return "inventory.facts." + strconv.FormatInt(id, 10) }

// Bind to the exact original card and pin, not metadata edit timestamps. The
// assigned numeric id and creation time distinguish a recreated local card.
func factsBinding(id int64, host string, port int, created string, pin HostKeyPin) string {
	return endpointRevision(id, "", host, port, created, "", pin)
}
func parseLocalFacts(raw, binding string) FactsResult {
	var zero FactsResult
	var r localFacts
	if len(raw) == 0 || len(raw) > 1024 || json.Unmarshal([]byte(raw), &r) != nil || r.Binding != binding || !r.RecordedFacts.Valid() {
		return zero
	}
	at, e := time.Parse(stampLayout, r.At)
	if e != nil || at.Year() < 1 || stamp(at) != r.At {
		return zero
	}
	b, _ := json.Marshal(r) // Closed scalar-only DTO is JSON-safe.
	if string(b) != raw {
		return zero
	}
	return r.FactsResult
}
func (t *AuthTx) RecordInventoryFacts(id int64, revision string, f validate.HostFacts, now time.Time) (FactsResult, error) {
	var zero FactsResult
	row, e := t.InventoryHostKeyTarget(id)
	if e != nil {
		return zero, e
	}
	if _, ok := validate.ExactHostKeyTarget(row.Host, row.Port); !ok || row.Revision != revision || row.Pin.Fingerprint == "" || row.Status == "host_key_mismatch" || !f.Valid() || (now.UTC().Year() < 1 || now.UTC().Year() > 9999) {
		return zero, ErrInventoryConflict
	}
	updated, e := nextInventoryTimestamp(row.UpdatedAt, now)
	if e != nil {
		return zero, e
	}
	r := localFacts{Binding: factsBinding(id, row.Host, row.Port, row.CreatedAt, row.Pin), FactsResult: FactsResult{RecordedFacts: f, At: stamp(now)}}
	b, _ := json.Marshal(r) // Closed scalar-only DTO is JSON-safe.
	if e = t.SetMeta(factsMarker(id), string(b)); e != nil {
		return zero, e
	}
	if e = t.exec("UPDATE server SET updated_at=? WHERE id=?", updated, id); e != nil {
		return zero, e
	}
	return r.FactsResult, nil
}
