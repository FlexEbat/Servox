package store

import (
	"crypto/sha256"
	"encoding/hex"
	"servox/internal/validate"
	"strconv"
	"strings"
)

type RecordedFacts = validate.HostFacts
type InventoryDetail struct {
	InventoryServer
	RecordedFacts    RecordedFacts         `json:"recorded_facts"`
	RecordedFactsAt  string                `json:"recorded_facts_at"`
	FactsAvailable   bool                  `json:"facts_available"`
	EndpointRevision string                `json:"endpoint_revision"`
	HostKey          HostKeyPin            `json:"host_key"`
	JumpTopology     InventoryJumpTopology `json:"jump_topology"`
	LastAccessCheck  AccessObservation     `json:"last_access_check"`
}

// endpointRevision binds an inspection to the exact committed record snapshot.
// Quote string fields before concatenation so an embedded separator cannot
// collide with another field. The digest is an opaque precondition, not a credential.
func endpointRevision(id int64, name, host string, port int, created, updated string, pin HostKeyPin) string {
	content := strings.Join([]string{strconv.FormatInt(id, 10), strconv.Quote(name), strconv.Quote(host), strconv.Itoa(port), strconv.Quote(created), strconv.Quote(updated), strconv.Quote(pin.Fingerprint), strconv.Quote(pin.KeyType), strconv.Quote(pin.PinnedAt)}, "\n")
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

type HostKeyTarget struct {
	Name, Status, CreatedAt, UpdatedAt, LastError string
	HasDraft                                      bool
	Host                                          string
	Port                                          int
	Revision                                      string
	Pin                                           HostKeyPin
}

// HostKeyPin contains public identity metadata only, never a private credential.
type HostKeyPin struct {
	Fingerprint string `json:"fingerprint"`
	KeyType     string `json:"key_type"`
	PinnedAt    string `json:"pinned_at"`
}
