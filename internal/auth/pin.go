package auth

import (
	"context"
	"servox/internal/sshx"
	"servox/internal/store"
	"servox/internal/validate"
)

type pinSelection struct {
	id        int64
	revision  string
	old, next sshx.HostKey
}
type pinResult struct {
	Old sshx.HostKey `json:"old"`
	New sshx.HostKey `json:"new"`
}

func readPinSelection(in Input) (pinSelection, error) {
	var q pinSelection
	var ok bool
	q.id, ok = validate.ParseID(in.ID)
	if !ok {
		return q, store.ErrInventoryNotFound
	}
	if len(in.Identity) != 5 {
		return q, validation("invalid_json", "")
	}
	for _, f := range []struct {
		name string
		dst  *string
	}{
		{"endpoint_revision", &q.revision}, {"fingerprint", &q.next.Fingerprint}, {"key_type", &q.next.KeyType}, {"previous_fingerprint", &q.old.Fingerprint}, {"previous_key_type", &q.old.KeyType},
	} {
		v, ok := field(in.Identity, f.name, "")
		if !ok {
			return q, validation("invalid_json", f.name)
		}
		*f.dst = v
	}
	if !validate.EndpointRevision(q.revision) {
		return q, validation("invalid_json", "endpoint_revision")
	}
	if !validate.HostFingerprint(q.next.Fingerprint) {
		return q, validation("fingerprint_invalid", "fingerprint")
	}
	if !validate.HostKeyType(q.next.KeyType) {
		return q, validation("key_type_invalid", "key_type")
	}
	if q.old != (sshx.HostKey{}) {
		if !validate.HostFingerprint(q.old.Fingerprint) {
			return q, validation("fingerprint_invalid", "previous_fingerprint")
		}
		if !validate.HostKeyType(q.old.KeyType) {
			return q, validation("key_type_invalid", "previous_key_type")
		}
	}
	return q, nil
}

func (s *Service) pinTarget(t *store.AuthTx, q pinSelection, expected *inspectionEndpoint) (inspectionEndpoint, bool, error) {
	target, known, e := s.inspectionTarget(t, q.id, q.revision, expected)
	if e != nil {
		return target, known, e
	}
	row, e := t.InventoryHostKeyTarget(q.id)
	if e != nil {
		return target, known, e
	}
	if row.HasDraft || row.Pin.Fingerprint != q.old.Fingerprint || row.Pin.KeyType != q.old.KeyType {
		return target, known, deny(409, "conflict_state")
	}
	return target, known, nil
}

// AcceptHostKey requires an independently confirmed expected public digest,
// the exact current pin and revision, a fresh signed exchange, and fresh
// authorization again after I/O. No SSH login or channel is performed.
func (s *Service) AcceptHostKey(ctx context.Context, session string, input func() (Input, error)) (Result, error) {
	const op = "servers.hostkey.accept"
	var out Result
	if e := s.authorized(ctx, session, op, nil); e != nil {
		return out, e
	}
	in, inputErr := input()
	var q pinSelection
	var target inspectionEndpoint
	var known bool
	e := s.authorized(ctx, session, op, func(t *store.AuthTx, a access) error {
		if inputErr != nil {
			return inputErr
		}
		var e error
		q, e = readPinSelection(in)
		if e != nil {
			return e
		}
		target, known, e = s.pinTarget(t, q, nil)
		if e != nil {
			return e
		}
		if e = t.TouchSession(a.s.ID, a.now); e != nil {
			return e
		}
		return s.event(t, withTarget(ctx, "server", q.id), "server.hostkey_accept_started", "ok", 0)
	})
	if known {
		markKnownHostKeyTarget(ctx, q.id, e == nil)
	}
	if e != nil {
		return out, e
	}
	proofs, e := s.inspectProofs(ctx, session, op, q.id, q.revision, target, q.next.KeyType)
	if e != nil {
		return out, e
	}
	proof := proofs[0]
	var rejection error
	e = s.authorized(ctx, session, op, func(t *store.AuthTx, a access) error {
		if _, _, e := s.pinTarget(t, q, &target); e != nil {
			return e
		}
		if proof != q.next {
			// A refused replacement of another type does not establish that
			// the current pin is absent. Only a signed observation of the
			// pinned type itself can establish that narrower mismatch.
			if q.old.KeyType == proof.KeyType {
				changed, e := t.ObserveHostKey(q.id, q.revision, proof.Fingerprint, proof.KeyType)
				if e != nil {
					return e
				}
				if changed {
					if e = s.event(t, withTarget(ctx, "server", q.id), "server.host_key_changed", "error", 409); e != nil {
						return e
					}
				}
			}
			rejection = deny(409, "host_key_mismatch")
			return s.event(t, withTarget(ctx, "server", q.id), "", "error", 409)
		}
		if e := t.AcceptHostKeyPin(q.id, q.revision, store.HostKeyPin{Fingerprint: q.old.Fingerprint, KeyType: q.old.KeyType}, store.HostKeyPin{Fingerprint: q.next.Fingerprint, KeyType: q.next.KeyType}, a.now); e != nil {
			return e
		}
		return s.event(t, withTarget(ctx, "server", q.id), "", "ok", 0)
	})
	if e != nil {
		return out, e
	}
	if rejection != nil {
		markTerminalAuditCommitted(ctx)
		return out, rejection
	}
	out.Data = pinResult{Old: q.old, New: q.next}
	return out, nil
}
