package store

import (
	"servox/internal/validate"
	"time"
)

func validPin(pin HostKeyPin) bool {
	if pin == (HostKeyPin{}) {
		return true
	}
	_, e := time.Parse(time.RFC3339Nano, pin.PinnedAt)
	return validate.HostFingerprint(pin.Fingerprint) && validate.HostKeyType(pin.KeyType) && e == nil
}

// ObserveHostKey records only an identity mismatch or its resolution. A signed
// handshake is not evidence of a working authenticated administrative session.
func (t *AuthTx) ObserveHostKey(id int64, revision, fingerprint, keyType string) (bool, error) {
	return t.ObserveHostKeys(id, revision, []HostKeyPin{{Fingerprint: fingerprint, KeyType: keyType}})
}

// ObserveHostKeys compares the pin against the complete nonempty signed list.
// Return true only on the transition into mismatch, for one durable event.
func (t *AuthTx) ObserveHostKeys(id int64, revision string, proofs []HostKeyPin) (bool, error) {
	row, e := t.InventoryHostKeyTarget(id)
	if e != nil {
		return false, e
	}
	if row.Revision != revision {
		return false, ErrInventoryConflict
	}
	if len(proofs) == 0 || len(proofs) > 5 {
		return false, ErrInventoryConflict
	}
	seen := make(map[string]bool, len(proofs))
	match := false
	for _, proof := range proofs {
		if !validate.HostFingerprint(proof.Fingerprint) || !validate.HostKeyType(proof.KeyType) || seen[proof.KeyType] {
			return false, ErrInventoryConflict
		}
		seen[proof.KeyType] = true
		if row.Pin.Fingerprint == proof.Fingerprint && row.Pin.KeyType == proof.KeyType {
			match = true
		}
	}
	if row.Pin.Fingerprint == "" {
		return false, t.exec("UPDATE server SET status='unknown',last_error='' WHERE id=? AND status='offline' AND last_error='dns_unreachable'", id)
	}
	if !match {
		return t.changed("UPDATE server SET status='host_key_mismatch',last_error='host_key_mismatch' WHERE id=? AND status IN ('unknown','offline')", id)
	}
	return false, t.exec("UPDATE server SET status='unknown',last_error='' WHERE id=? AND (status='host_key_mismatch' OR (status='offline' AND last_error='dns_unreachable'))", id)
}

// AcceptHostKeyPin publishes a verified explicit trust decision locally. It
// never creates a credential, sets online, or enables remote terminal access.
func (t *AuthTx) AcceptHostKeyPin(id int64, revision string, old, next HostKeyPin, now time.Time) error {
	row, e := t.InventoryHostKeyTarget(id)
	if e != nil {
		return e
	}
	if row.HasDraft || row.Revision != revision || row.Pin.Fingerprint != old.Fingerprint || row.Pin.KeyType != old.KeyType || !validate.HostFingerprint(next.Fingerprint) || !validate.HostKeyType(next.KeyType) {
		return ErrInventoryConflict
	}
	updated, e := nextInventoryTimestamp(row.UpdatedAt, now)
	if e != nil {
		return e
	}
	if e = t.exec("UPDATE server SET host_key_fingerprint=?,host_key_type=?,host_key_pinned_at=?,status='unknown',last_error='',updated_at=? WHERE id=?", next.Fingerprint, next.KeyType, stamp(now), updated, id); e != nil {
		return e
	}
	return t.exec("UPDATE meta SET value='v2' WHERE key='inventory.card.'||?", id)
}

// FlagHostKeyMismatch records the fixed category after a pinned handshake
// refuses the offered identity, without saving that peer's raw key or text.
func (t *AuthTx) FlagHostKeyMismatch(id int64, revision string) (bool, error) {
	row, e := t.InventoryHostKeyTarget(id)
	if e != nil {
		return false, e
	}
	if row.Revision != revision || row.Pin.Fingerprint == "" {
		return false, ErrInventoryConflict
	}
	return t.changed("UPDATE server SET status='host_key_mismatch',last_error='host_key_mismatch' WHERE id=? AND status IN ('unknown','offline')", id)
}

// DNS failure is a recorded observation, not an authenticated connectivity
// state. Never erase a known key mismatch just because resolution failed.
func (t *AuthTx) RecordDNSOffline(id int64, revision string) error {
	row, e := t.InventoryHostKeyTarget(id)
	if e != nil {
		return e
	}
	if row.Revision != revision {
		return ErrInventoryConflict
	}
	return t.exec("UPDATE server SET status='offline',last_error='dns_unreachable' WHERE id=? AND status IN ('unknown','offline')", id)
}
