package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql/driver"
	"encoding/base64"
	"modernc.org/sqlite"
	"strconv"
	"strings"
	"time"

	"servox/internal/secrets"
)

const serviceKeyPurpose = "server_credential.private_key_enc"
const serviceKeyPrefix = "ssh-ed25519 "

// RFC 4251/8709: two length-prefixed strings, algorithm and 32-byte public key.
const ed25519WirePrefix = "\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"

type ServiceKeyDraft struct {
	State            string                   `json:"state"`
	PublicKey        string                   `json:"public_key"`
	Fingerprint      string                   `json:"fingerprint"`
	CreatedAt        string                   `json:"created_at"`
	EndpointRevision string                   `json:"endpoint_revision"`
	ProofAvailable   bool                     `json:"proof_available"`
	LastProof        *ServiceProofObservation `json:"last_proof"`
}

func serviceKeyMarker(id int64) string { return "inventory.key." + strconv.FormatInt(id, 10) }

func serviceKeyFingerprint(public string) (string, bool) {
	raw, ok := strings.CutPrefix(public, serviceKeyPrefix)
	if !ok || len(raw) != 68 {
		return "", false
	}
	wire, e := base64.StdEncoding.Strict().DecodeString(raw)
	if e != nil || len(wire) != len(ed25519WirePrefix)+ed25519.PublicKeySize || !strings.HasPrefix(string(wire), ed25519WirePrefix) {
		return "", false
	}
	sum := sha256.Sum256(wire)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), true
}

// A single canonical public metadata validator is shared by the SQL catalog
// classification and the detail projection. It only receives public fields.
func serviceKeyPublicMetadata(public, created string) (string, bool) {
	fp, ok := serviceKeyFingerprint(public)
	if at, e := time.Parse(time.RFC3339Nano, created); !ok || e != nil || stamp(at) != created {
		return "", false
	}
	return fp, true
}

func init() {
	sqlite.MustRegisterDeterministicScalarFunction("servox_service_key_public_valid", 2, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		public, publicOK := args[0].(string)
		created, dateOK := args[1].(string)
		if !publicOK || !dateOK {
			return int64(0), nil
		}
		if _, ok := serviceKeyPublicMetadata(public, created); !ok {
			return int64(0), nil
		}
		return int64(1), nil
	})
}

// Only the already validated historical version may use the v1 credential
// contract. Missing SQL tables or unknown versions must not trigger fallback.
func (t *AuthTx) candidateStorageEnabled() (bool, error) {
	switch t.mainVersion {
	case historicalSchemaVersion:
		return false, nil
	case mainSchemaVersion:
		return true, nil
	default:
		return false, ErrInventoryConflict
	}
}

func (t *AuthTx) serviceKeyProjection(id int64, row HostKeyTarget) (ServiceKeyDraft, error) {
	if _, e := t.candidateStorageEnabled(); e != nil {
		return ServiceKeyDraft{}, e
	}
	if row.Pin.Fingerprint == "" {
		return ServiceKeyDraft{}, ErrInventoryConflict
	}
	out := ServiceKeyDraft{State: "absent", EndpointRevision: row.Revision}
	if !row.HasDraft {
		return out, nil
	}
	if e := t.db.QueryRowContext(t.ctx, "SELECT public_key,created_at FROM server_credential WHERE server_id=?", id).Scan(&out.PublicKey, &out.CreatedAt); e != nil {
		return ServiceKeyDraft{}, e
	}
	fp, ok := serviceKeyPublicMetadata(out.PublicKey, out.CreatedAt)
	if !ok {
		return ServiceKeyDraft{}, ErrInventoryConflict
	}
	out.State = "local_only"
	out.Fingerprint = fp
	return out, nil
}

// ServiceKeyDraft returns only the public projection of a recognized local
// draft. This public projection never decodes the private seed.
func (t *AuthTx) ServiceKeyDraft(id int64) (ServiceKeyDraft, error) {
	row, e := t.InventoryHostKeyTarget(id)
	if e != nil {
		return ServiceKeyDraft{}, e
	}
	return t.serviceKeyProjection(id, row)
}

func (t *AuthTx) draftMutationTarget(id int64, revision, name string, now time.Time) (HostKeyTarget, ServiceKeyDraft, string, error) {
	row, e := t.InventoryHostKeyTarget(id)
	if e != nil {
		return row, ServiceKeyDraft{}, "", e
	}
	if row.Revision != revision {
		return row, ServiceKeyDraft{}, "", ErrInventoryConflict
	}
	if row.Name != name {
		return row, ServiceKeyDraft{}, "", ErrInventoryConfirmation
	}
	out, e := t.serviceKeyProjection(id, row)
	if e != nil {
		return row, out, "", e
	}
	updated, e := nextInventoryTimestamp(row.UpdatedAt, now)
	return row, out, updated, e
}

// IssueServiceKeyDraft creates a unique sealed Ed25519 seed on the panel only.
// The explicit marker and inactive columns distinguish it from managed keys.
func (t *AuthTx) IssueServiceKeyDraft(id int64, revision, name string, key secrets.Secret, now time.Time) (ServiceKeyDraft, error) {
	row, _, updated, e := t.draftMutationTarget(id, revision, name, now)
	if e != nil {
		return ServiceKeyDraft{}, e
	}
	if row.HasDraft || row.Status == "host_key_mismatch" {
		return ServiceKeyDraft{}, ErrInventoryConflict
	}
	seed := make([]byte, ed25519.SeedSize)
	defer clear(seed)
	_, _ = rand.Read(seed)
	priv := ed25519.NewKeyFromSeed(seed)
	defer clear(priv)
	wire := append([]byte(ed25519WirePrefix), priv[ed25519.SeedSize:]...)
	public := serviceKeyPrefix + base64.StdEncoding.EncodeToString(wire)
	secret := secrets.New(seed)
	defer secret.Wipe()
	sealed, e := secrets.Seal(key, serviceKeyPurpose, id, secret)
	if e != nil {
		return ServiceKeyDraft{}, e
	}
	return t.insertServiceKeyDraft(id, public, sealed, updated)
}

func (t *AuthTx) insertServiceKeyDraft(id int64, public, sealed, updated string) (ServiceKeyDraft, error) {
	enabled, e := t.candidateStorageEnabled()
	if e != nil {
		return ServiceKeyDraft{}, e
	}
	query := "SELECT EXISTS(SELECT 1 FROM server_credential WHERE public_key=?)"
	if enabled {
		query = "SELECT EXISTS(SELECT 1 FROM server_credential WHERE public_key=?1 UNION ALL SELECT 1 FROM server_credential_candidate WHERE public_key=?1)"
	}
	var duplicate bool
	e = t.db.QueryRowContext(t.ctx, query, public).Scan(&duplicate)
	if e != nil {
		return ServiceKeyDraft{}, e
	}
	if duplicate {
		return ServiceKeyDraft{}, ErrInventoryConflict
	}
	if e = t.exec("INSERT INTO server_credential(server_id,public_key,private_key_enc,created_at,rotate_after,prev_public_key) VALUES(?,?,?,?,'','')", id, public, sealed, updated); e != nil {
		return ServiceKeyDraft{}, e
	}
	if e = t.exec("INSERT INTO meta(key,value) VALUES(?,'local-v1')", serviceKeyMarker(id)); e != nil {
		return ServiceKeyDraft{}, e
	}
	if e = t.exec("UPDATE server SET updated_at=? WHERE id=?", updated, id); e != nil {
		return ServiceKeyDraft{}, e
	}
	return t.ServiceKeyDraft(id)
}

// DiscardServiceKeyDraft deletes only the current explicit local draft. It
// cannot claim remote revocation or erasure of old encrypted backups.
func (t *AuthTx) DiscardServiceKeyDraft(id int64, revision, name, fingerprint string, now time.Time) (ServiceKeyDraft, error) {
	row, out, updated, e := t.draftMutationTarget(id, revision, name, now)
	if e != nil {
		return ServiceKeyDraft{}, e
	}
	if !row.HasDraft || out.Fingerprint != fingerprint {
		return ServiceKeyDraft{}, ErrInventoryConflict
	}
	// draftMutationTarget already checked the known schema version above.
	if t.mainVersion == mainSchemaVersion {
		var candidate bool
		if e = t.db.QueryRowContext(t.ctx, "SELECT EXISTS(SELECT 1 FROM server_credential_candidate WHERE server_id=?)", id).Scan(&candidate); e != nil {
			return ServiceKeyDraft{}, e
		}
		if candidate {
			return ServiceKeyDraft{}, ErrInventoryConflict
		}
	}
	if e = t.exec("DELETE FROM server_credential WHERE server_id=?", id); e != nil {
		return ServiceKeyDraft{}, e
	}
	if e = t.exec("DELETE FROM meta WHERE key IN (?,?,?)", serviceKeyMarker(id), serviceProofMarker(id), candidateAttemptMarker(id)); e != nil {
		return ServiceKeyDraft{}, e
	}
	if e = t.exec("UPDATE server SET updated_at=? WHERE id=?", updated, id); e != nil {
		return ServiceKeyDraft{}, e
	}
	return t.ServiceKeyDraft(id)
}
