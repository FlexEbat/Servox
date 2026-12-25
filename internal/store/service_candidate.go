package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"servox/internal/secrets"
	"servox/internal/validate"
)

const candidatePurpose = "server_credential_candidate.private_key_enc"
const candidatePolicyMarker = "inventory.candidate-policy-revision"

func (t *AuthTx) CandidatePolicyRevision() (string, error) {
	revision, found, e := t.GetMeta(t.ctx, candidatePolicyMarker)
	if e != nil {
		return "", e
	}
	if found && !validate.EndpointRevision(revision) {
		return "", ErrInventoryConflict
	}
	return revision, nil
}

type ServiceCandidate struct {
	State              string                   `json:"state"`
	PublicKey          string                   `json:"public_key"`
	Fingerprint        string                   `json:"fingerprint"`
	CreatedAt          string                   `json:"created_at"`
	EndpointRevision   string                   `json:"endpoint_revision"`
	CurrentFingerprint string                   `json:"current_fingerprint"`
	CurrentCreatedAt   string                   `json:"current_created_at"`
	ProofAvailable     bool                     `json:"proof_available"`
	PromoteAvailable   bool                     `json:"promote_available"`
	LastProof          *ServiceProofObservation `json:"last_proof"`
}
type CandidateExpectation struct {
	Revision, Name, CurrentFingerprint, CandidateFingerprint string
	// Captured by the server before a proof starts, never accepted from HTTP.
	CurrentCreatedAt, CandidateCreatedAt, Attempt string
}
type candidateRecord struct {
	ServiceCandidate
	binding, proofBinding, proofRevision, attempt string
	observation                                   ServiceProofObservation
}

func candidateAttemptMarker(id int64) string {
	return "inventory.candidate-attempt." + strconv.FormatInt(id, 10)
}

func bindingDigest(parts ...string) string {
	// All binding components below are fixed canonical encodings, digests or
	// timestamps; they cannot contain the delimiter.
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:])
}
func candidateBinding(id int64, row HostKeyTarget, v ServiceCandidate) string {
	return bindingDigest(factsBinding(id, row.Host, row.Port, row.CreatedAt, row.Pin), v.CurrentFingerprint, v.CurrentCreatedAt, v.Fingerprint, v.CreatedAt)
}
func candidateProofBinding(rec candidateRecord, scope, revision string, obs ServiceProofObservation) string {
	return bindingDigest(rec.binding, scope, revision, obs.Outcome, obs.CheckedAt)
}

// candidateRecord reads only public metadata; malformed or misbound rows may
// not become a signing or promotion target. The current row stays independent.
func (t *AuthTx) candidateRecord(id int64) (HostKeyTarget, candidateRecord, error) {
	if t.mainVersion != mainSchemaVersion {
		return HostKeyTarget{}, candidateRecord{}, ErrInventoryConflict
	}
	row, e := t.InventoryHostKeyTarget(id)
	var rec candidateRecord
	if e != nil {
		return row, rec, e
	}
	current, e := t.serviceKeyProjection(id, row)
	if e != nil {
		return row, rec, e
	}
	if current.State != "local_only" {
		return row, rec, ErrInventoryConflict
	}
	rec.ServiceCandidate = ServiceCandidate{State: "absent", CurrentFingerprint: current.Fingerprint, CurrentCreatedAt: current.CreatedAt, EndpointRevision: row.Revision}
	var found bool
	rec.attempt, found, e = t.GetMeta(t.ctx, candidateAttemptMarker(id))
	if e != nil {
		return row, candidateRecord{}, e
	}
	if found && !validate.EndpointRevision(rec.attempt) {
		return row, candidateRecord{}, ErrInventoryConflict
	}
	var baseFingerprint, baseCreated string
	e = t.db.QueryRowContext(t.ctx, `SELECT public_key,created_at,base_fingerprint,base_created_at,binding,proof_outcome,proof_checked_at,proof_binding,proof_revision FROM server_credential_candidate WHERE server_id=?`, id).Scan(&rec.PublicKey, &rec.CreatedAt, &baseFingerprint, &baseCreated, &rec.binding, &rec.observation.Outcome, &rec.observation.CheckedAt, &rec.proofBinding, &rec.proofRevision)
	if errors.Is(e, sql.ErrNoRows) {
		if found {
			return row, candidateRecord{}, ErrInventoryConflict
		}
		return row, rec, nil
	}
	if e != nil {
		return row, candidateRecord{}, e
	}
	fp, ok := serviceKeyPublicMetadata(rec.PublicKey, rec.CreatedAt)
	rec.Fingerprint = fp
	if !ok || fp == current.Fingerprint || rec.CreatedAt <= current.CreatedAt || baseFingerprint != current.Fingerprint || baseCreated != current.CreatedAt || rec.binding != candidateBinding(id, row, rec.ServiceCandidate) {
		return row, candidateRecord{}, ErrInventoryConflict
	}
	var duplicate bool
	if e = t.db.QueryRowContext(t.ctx, "SELECT EXISTS(SELECT 1 FROM server_credential WHERE public_key=?)", rec.PublicKey).Scan(&duplicate); e != nil {
		return row, candidateRecord{}, e
	}
	if duplicate {
		return row, candidateRecord{}, ErrInventoryConflict
	}
	if rec.observation.Outcome != "" {
		if found {
			return row, candidateRecord{}, ErrInventoryConflict
		}
		at, e := time.Parse(stampLayout, rec.observation.CheckedAt)
		if e != nil || stamp(at) != rec.observation.CheckedAt || at.Year() < 1 || !validate.EndpointRevision(rec.proofBinding) || !validate.EndpointRevision(rec.proofRevision) || (rec.observation.Outcome != "verified" && rec.observation.Outcome != "unconfirmed") {
			return row, candidateRecord{}, ErrInventoryConflict
		}
	} else if rec.observation.CheckedAt != "" || rec.proofBinding != "" || rec.proofRevision != "" {
		return row, candidateRecord{}, ErrInventoryConflict
	}
	rec.State = "local_only"
	return row, rec, nil
}

// scope is an opaque digest of the current service policy and interactive
// account/session. A proof never transfers between authorization scopes.
func candidateView(row HostKeyTarget, rec candidateRecord, scope string, now time.Time) ServiceCandidate {
	v := rec.ServiceCandidate
	v.ProofAvailable = v.State == "local_only" && row.Status != "host_key_mismatch" && validate.EndpointRevision(scope)
	if v.ProofAvailable && rec.observation.Outcome != "" && rec.proofRevision == row.Revision && rec.proofBinding == candidateProofBinding(rec, scope, row.Revision, rec.observation) {
		obs := rec.observation
		v.LastProof = &obs
		at, _ := time.Parse(stampLayout, obs.CheckedAt)
		v.PromoteAvailable = obs.Outcome == "verified" && !now.Before(at) && now.Sub(at) <= 5*time.Minute
	}
	return v
}
func (t *AuthTx) ServiceCandidate(id int64, scope string, now time.Time) (ServiceCandidate, error) {
	row, rec, e := t.candidateRecord(id)
	if e != nil {
		return ServiceCandidate{}, e
	}
	return candidateView(row, rec, scope, now), nil
}
func (t *AuthTx) candidateTarget(id int64, want CandidateExpectation, existing bool) (HostKeyTarget, candidateRecord, error) {
	row, rec, e := t.candidateRecord(id)
	if e != nil {
		return row, rec, e
	}
	if row.Revision != want.Revision || rec.CurrentFingerprint != want.CurrentFingerprint || existing != (rec.State == "local_only") || existing && rec.Fingerprint != want.CandidateFingerprint || want.CurrentCreatedAt != "" && rec.CurrentCreatedAt != want.CurrentCreatedAt || want.CandidateCreatedAt != "" && rec.CreatedAt != want.CandidateCreatedAt {
		return row, rec, ErrInventoryConflict
	}
	if row.Name != want.Name {
		return row, rec, ErrInventoryConfirmation
	}
	return row, rec, nil
}
func (t *AuthTx) IssueServiceCandidate(id int64, want CandidateExpectation, key secrets.Secret, now time.Time) error {
	row, rec, e := t.candidateTarget(id, want, false)
	if e != nil {
		return e
	}
	if row.Status == "host_key_mismatch" {
		return ErrInventoryConflict
	}
	updated, e := nextInventoryTimestamp(row.UpdatedAt, now)
	if e != nil {
		return e
	}
	seed := make([]byte, ed25519.SeedSize)
	defer clear(seed)
	_, _ = rand.Read(seed)
	priv := ed25519.NewKeyFromSeed(seed)
	defer clear(priv)
	rec.PublicKey = serviceKeyPrefix + base64.StdEncoding.EncodeToString(append([]byte(ed25519WirePrefix), priv[ed25519.SeedSize:]...))
	rec.Fingerprint, _ = serviceKeyFingerprint(rec.PublicKey)
	rec.CreatedAt = updated

	secret := secrets.New(seed)
	defer secret.Wipe()
	sealed, e := secrets.Seal(key, candidatePurpose, id, secret)
	if e != nil {
		return e
	}
	return t.insertServiceCandidate(id, row, rec, sealed, updated)
}

func (t *AuthTx) insertServiceCandidate(id int64, row HostKeyTarget, rec candidateRecord, sealed, updated string) error {
	var duplicate bool
	if e := t.db.QueryRowContext(t.ctx, "SELECT EXISTS(SELECT 1 FROM server_credential WHERE public_key=?1 UNION ALL SELECT 1 FROM server_credential_candidate WHERE public_key=?1)", rec.PublicKey).Scan(&duplicate); e != nil {
		return e
	}
	if duplicate {
		return ErrInventoryConflict
	}
	if e := t.exec("INSERT INTO server_credential_candidate(server_id,public_key,private_key_enc,created_at,base_fingerprint,base_created_at,binding,proof_outcome,proof_checked_at,proof_binding,proof_revision) VALUES(?,?,?,?,?,?,?,'','','','')", id, rec.PublicKey, sealed, rec.CreatedAt, rec.CurrentFingerprint, rec.CurrentCreatedAt, candidateBinding(id, row, rec.ServiceCandidate)); e != nil {
		return e
	}
	return t.exec("UPDATE server SET updated_at=? WHERE id=?", updated, id)
}
func (t *AuthTx) DiscardServiceCandidate(id int64, want CandidateExpectation, now time.Time) error {
	row, _, e := t.candidateTarget(id, want, true)
	if e != nil {
		return e
	}
	updated, e := nextInventoryTimestamp(row.UpdatedAt, now)
	if e != nil {
		return e
	}
	if e = t.exec("DELETE FROM server_credential_candidate WHERE server_id=?", id); e != nil {
		return e
	}
	if e = t.exec("DELETE FROM meta WHERE key=?", candidateAttemptMarker(id)); e != nil {
		return e
	}
	return t.exec("UPDATE server SET updated_at=? WHERE id=?", updated, id)
}
func (t *AuthTx) CandidateProofTarget(id int64, want CandidateExpectation) (HostKeyTarget, ServiceCandidate, error) {
	row, rec, e := t.candidateTarget(id, want, true)
	if e != nil {
		return row, ServiceCandidate{}, e
	}
	if row.Status == "host_key_mismatch" || want.Attempt != "" && rec.attempt != want.Attempt {
		return row, ServiceCandidate{}, ErrInventoryConflict
	}
	return row, rec.ServiceCandidate, nil
}

// BeginCandidateProof retires both earlier observations and in-flight intents
// before any external operation. Its random nonsecret attempt identity is
// committed with intent audit, never sent to the browser or peer.
func (t *AuthTx) BeginCandidateProof(id int64, want CandidateExpectation) (string, error) {
	want.Attempt = ""
	if _, _, e := t.CandidateProofTarget(id, want); e != nil {
		return "", e
	}
	if e := t.ClearCandidateProof(id); e != nil {
		return "", e
	}
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	attempt := hex.EncodeToString(nonce)
	if e := t.SetMeta(candidateAttemptMarker(id), attempt); e != nil {
		return "", e
	}
	return attempt, nil
}
func (t *AuthTx) ClearCandidateProof(id int64) error {
	enabled, e := t.candidateStorageEnabled()
	if e != nil {
		return e
	}
	if !enabled {
		return nil
	}
	if e := t.exec("UPDATE server_credential_candidate SET proof_outcome='',proof_checked_at='',proof_binding='',proof_revision='' WHERE server_id=?", id); e != nil {
		return e
	}
	return t.exec("DELETE FROM meta WHERE key=?", candidateAttemptMarker(id))
}
func (t *AuthTx) WithCandidateProofSeed(id int64, want CandidateExpectation, key secrets.Secret, sign func(secrets.Secret) error) error {
	if !validate.EndpointRevision(want.Attempt) {
		return ErrInventoryConflict
	}
	_, candidate, e := t.CandidateProofTarget(id, want)
	if e != nil {
		return e
	}
	return t.withCandidateSeed(id, candidate, key, sign)
}

// The sole other caller is atomic promotion after checking the verified proof.
func (t *AuthTx) withCandidateSeed(id int64, candidate ServiceCandidate, key secrets.Secret, use func(secrets.Secret) error) error {
	var sealed string
	if e := t.db.QueryRowContext(t.ctx, "SELECT private_key_enc FROM server_credential_candidate WHERE server_id=?", id).Scan(&sealed); e != nil {
		return e
	}
	seed, e := secrets.Open(key, candidatePurpose, id, sealed)
	if e != nil {
		return ErrInventoryConflict
	}
	defer seed.Wipe()
	if !serviceProofSeedMatches(seed, candidate.PublicKey) {
		return ErrInventoryConflict
	}
	return use(seed)
}
func (t *AuthTx) RecordCandidateProof(id int64, want CandidateExpectation, scope string, verified bool, now time.Time) error {
	row, rec, e := t.candidateTarget(id, want, true)
	if e != nil {
		return e
	}
	if _, ok := validate.ExactHostKeyTarget(row.Host, row.Port); !ok || row.Status == "host_key_mismatch" || !validate.EndpointRevision(want.Attempt) || rec.attempt != want.Attempt || !validate.EndpointRevision(scope) || now.UTC().Year() < 1 || now.UTC().Year() > 9999 {
		return ErrInventoryConflict
	}
	updated, e := nextInventoryTimestamp(row.UpdatedAt, now)
	if e != nil {
		return e
	}
	obs := ServiceProofObservation{Outcome: "unconfirmed", CheckedAt: stamp(now)}
	if verified {
		obs.Outcome = "verified"
	}
	revision := endpointRevision(id, row.Name, row.Host, row.Port, row.CreatedAt, updated, row.Pin)
	if e = t.exec("UPDATE server_credential_candidate SET proof_outcome=?,proof_checked_at=?,proof_binding=?,proof_revision=? WHERE server_id=?", obs.Outcome, obs.CheckedAt, candidateProofBinding(rec, scope, revision, obs), revision, id); e != nil {
		return e
	}
	// Compare and consume the exact in-flight epoch in this same transaction.
	// An old callback cannot overwrite this result or reuse the proof intent.
	consumed, e := t.changed("DELETE FROM meta WHERE key=? AND value=?", candidateAttemptMarker(id), want.Attempt)
	if e != nil {
		return e
	}
	if !consumed {
		return ErrInventoryConflict
	}
	return t.exec("UPDATE server SET updated_at=? WHERE id=?", updated, id)
}
func (t *AuthTx) PromoteServiceCandidate(id int64, want CandidateExpectation, scope string, key secrets.Secret, now time.Time) error {
	row, rec, e := t.candidateTarget(id, want, true)
	if e != nil {
		return e
	}
	if !candidateView(row, rec, scope, now).PromoteAvailable {
		return ErrInventoryConflict
	}
	// Validate both independent existing seeds; promotion is a local atomic
	// replacement, never a copy of ciphertext between different AAD purposes.
	if e = t.WithServiceProofSeed(id, want.Revision, want.CurrentFingerprint, key, func(secrets.Secret) error { return nil }); e != nil {
		return e
	}
	var sealed string
	if e = t.withCandidateSeed(id, rec.ServiceCandidate, key, func(seed secrets.Secret) error {
		var err error
		sealed, err = secrets.Seal(key, serviceKeyPurpose, id, seed)
		return err
	}); e != nil {
		return e
	}
	updated, e := nextInventoryTimestamp(row.UpdatedAt, now)
	if e != nil {
		return e
	}
	if e = t.exec("UPDATE server_credential SET public_key=?,private_key_enc=?,created_at=? WHERE server_id=?", rec.PublicKey, sealed, rec.CreatedAt, id); e != nil {
		return e
	}
	if e = t.exec("DELETE FROM server_credential_candidate WHERE server_id=?", id); e != nil {
		return e
	}
	if e = t.exec("DELETE FROM meta WHERE key IN (?,?)", serviceProofMarker(id), candidateAttemptMarker(id)); e != nil {
		return e
	}
	return t.exec("UPDATE server SET updated_at=? WHERE id=?", updated, id)
}
