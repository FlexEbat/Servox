// Package audit defines the canonical, secret-free envelope of a Servox audit record.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"
const Stamp = "2006-01-02T15:04:05.000000000Z"

// Details is deliberately closed. Request bodies, headers, credentials, arbitrary
// error text, query strings and free-form notes cannot be passed to the writer.
type Details struct {
	Status  int    `json:"http_status,omitempty"`
	NewRole string `json:"new_role,omitempty"`
	OldRole string `json:"old_role,omitempty"`
}

// Valid accepts either no role metadata or a complete transition between panel
// roles. Free-form provider claims and arbitrary strings are never journaled.
func (d Details) Valid() bool {
	if d.OldRole == "" && d.NewRole == "" {
		return true
	}
	role := func(v string) bool { return v == "viewer" || v == "operator" || v == "admin" }
	return role(d.OldRole) && role(d.NewRole) && d.OldRole != d.NewRole
}

type Record struct {
	ID, ActorID, EntityID, ServerID                          int64
	Action, ActorName, ActorType, At, EntityType, IP, Result string
	Details                                                  Details
}
type Event struct {
	Record
	PrevHash, Hash string
}
type Filter struct {
	Action, Actor, Result, From, To string
	Server                          int64
}
type Verification struct {
	OK          bool  `json:"ok"`
	OKThrough   int64 `json:"ok_through"`
	FirstBroken int64 `json:"first_broken"`
}
type Checkpoint struct {
	ID   int64  `json:"id"`
	Hash string `json:"hash"`
}

func ref(n int64) any {
	if n == 0 {
		return nil
	}
	return strconv.FormatInt(n, 10)
}
func (r Record) fields() map[string]any {
	return map[string]any{"action": r.Action, "actor_id": ref(r.ActorID), "actor_name": r.ActorName, "actor_type": r.ActorType, "at": r.At, "details": r.Details, "entity_id": ref(r.EntityID), "entity_type": r.EntityType, "id": strconv.FormatInt(r.ID, 10), "ip": r.IP, "result": r.Result, "server_id": ref(r.ServerID)}
}
func (v Event) MarshalJSON() ([]byte, error) {
	p := v.fields()
	p["hash"] = v.Hash
	p["prev_hash"] = v.PrevHash
	return json.Marshal(p)
}
func ValidHash(s string) bool {
	_, e := hex.DecodeString(s)
	return len(s) == 64 && e == nil && s == strings.ToLower(s)
}
func Time(raw string) (string, error) {
	t, e := time.Parse(time.RFC3339Nano, raw)
	if e != nil {
		return "", e
	}
	return t.UTC().Format(Stamp), nil
}

// Hash v1: the 32 binary bytes of the previous digest followed by compact UTF-8
// JSON. encoding/json sorts map keys; all values are constrained to integers,
// strings, null and the fixed Details schema. No host-specific formatting.
func Fingerprint(prev string, r Record) (string, error) {
	if !ValidHash(prev) {
		return "", errors.New("invalid previous audit digest")
	}
	p, _ := hex.DecodeString(prev)
	b, _ := json.Marshal(r.fields())
	sum := sha256.Sum256(append(p, b...))
	return hex.EncodeToString(sum[:]), nil
}
