package store

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"servox/internal/secrets"
	"servox/internal/validate"
	"strconv"
	"time"
)

// ServiceProofObservation is historical evidence of one explicit attempt.
// It does not activate the draft or assert persistent access.
type ServiceProofObservation struct {
	Outcome   string `json:"outcome"`
	CheckedAt string `json:"checked_at"`
}
type serviceProofRecord struct {
	Binding string `json:"binding"`
	ServiceProofObservation
}

func serviceProofMarker(id int64) string {
	return "inventory.service-proof." + strconv.FormatInt(id, 10)
}
func serviceProofBinding(id int64, row HostKeyTarget, draft ServiceKeyDraft, user string) string {
	sum := sha256.Sum256([]byte(factsBinding(id, row.Host, row.Port, row.CreatedAt, row.Pin) + "\n" + draft.Fingerprint + "\n" + draft.CreatedAt + "\n" + user))
	return hex.EncodeToString(sum[:])
}

// ServiceProofDraft validates the same canonical local inactive shape, pin,
// exact revision and public identity without reading any private material.
func (t *AuthTx) ServiceProofDraft(id int64, revision, fingerprint string) (HostKeyTarget, ServiceKeyDraft, error) {
	row, e := t.InventoryHostKeyTarget(id)
	if e != nil {
		return row, ServiceKeyDraft{}, e
	}
	if row.Revision != revision || !row.HasDraft || row.Pin.Fingerprint == "" || row.Status == "host_key_mismatch" {
		return row, ServiceKeyDraft{}, ErrInventoryConflict
	}
	draft, e := t.serviceKeyProjection(id, row)
	if e != nil {
		return row, draft, e
	}
	if draft.Fingerprint != fingerprint {
		return row, ServiceKeyDraft{}, ErrInventoryConflict
	}
	return row, draft, nil
}

// WithServiceProofSeed is used only by the explicit authenticated proof's
// local signing callback. The caller operates inside this short transaction;
// it must not perform network I/O or retain the Secret past the callback.
func (t *AuthTx) WithServiceProofSeed(id int64, revision, fingerprint string, key secrets.Secret, sign func(secrets.Secret) error) error {
	_, draft, e := t.ServiceProofDraft(id, revision, fingerprint)
	if e != nil {
		return e
	}
	var sealed string
	if e = t.db.QueryRowContext(t.ctx, "SELECT private_key_enc FROM server_credential WHERE server_id=?", id).Scan(&sealed); e != nil {
		return e
	}
	seed, e := secrets.Open(key, serviceKeyPurpose, id, sealed)
	if e != nil {
		return ErrInventoryConflict
	}
	defer seed.Wipe()
	if !serviceProofSeedMatches(seed, draft.PublicKey) {
		return ErrInventoryConflict
	}
	return sign(seed)
}

func serviceProofSeedMatches(seed secrets.Secret, public string) bool {
	if len(seed.Reveal()) != ed25519.SeedSize {
		return false
	}
	priv := ed25519.NewKeyFromSeed(seed.Reveal())
	defer clear(priv)
	wire := append([]byte(ed25519WirePrefix), priv[ed25519.SeedSize:]...)
	return serviceKeyPrefix+base64.StdEncoding.EncodeToString(wire) == public
}

func (t *AuthTx) ServiceProofObservation(id int64, draft ServiceKeyDraft, user string) (*ServiceProofObservation, error) {
	row, e := t.InventoryHostKeyTarget(id)
	if e != nil {
		return nil, e
	}
	if draft.State != "local_only" || row.Revision != draft.EndpointRevision || row.Status == "host_key_mismatch" || !validate.ServiceProofUser(user) {
		return nil, nil
	}
	raw, e := t.Meta(serviceProofMarker(id))
	if e != nil {
		return nil, e
	}
	var rec serviceProofRecord
	if len(raw) == 0 || len(raw) > 512 || json.Unmarshal([]byte(raw), &rec) != nil || rec.Binding != serviceProofBinding(id, row, draft, user) || (rec.Outcome != "verified" && rec.Outcome != "unconfirmed") {
		return nil, nil
	}
	at, e := time.Parse(stampLayout, rec.CheckedAt)
	if e != nil || at.Year() < 1 || stamp(at) != rec.CheckedAt {
		return nil, nil
	}
	canonical, _ := json.Marshal(rec)
	if string(canonical) != raw {
		return nil, nil
	}
	return &rec.ServiceProofObservation, nil
}

func (t *AuthTx) RecordServiceProof(id int64, revision, fingerprint, user string, verified bool, now time.Time) (ServiceProofObservation, error) {
	var zero ServiceProofObservation
	row, draft, e := t.ServiceProofDraft(id, revision, fingerprint)
	if e != nil {
		return zero, e
	}
	if _, ok := validate.ExactHostKeyTarget(row.Host, row.Port); !ok || !validate.ServiceProofUser(user) || now.UTC().Year() < 1 || now.UTC().Year() > 9999 {
		return zero, ErrInventoryConflict
	}
	updated, e := nextInventoryTimestamp(row.UpdatedAt, now)
	if e != nil {
		return zero, e
	}
	outcome := "unconfirmed"
	if verified {
		outcome = "verified"
	}
	rec := serviceProofRecord{Binding: serviceProofBinding(id, row, draft, user), ServiceProofObservation: ServiceProofObservation{Outcome: outcome, CheckedAt: stamp(now)}}
	raw, _ := json.Marshal(rec)
	if e = t.SetMeta(serviceProofMarker(id), string(raw)); e != nil {
		return zero, e
	}
	if e = t.exec("UPDATE server SET updated_at=? WHERE id=?", updated, id); e != nil {
		return zero, e
	}
	return rec.ServiceProofObservation, nil
}
