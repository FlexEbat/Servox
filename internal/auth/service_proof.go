package auth

import (
	"context"
	"errors"
	"net/netip"
	"servox/internal/secrets"
	"servox/internal/sshx"
	"servox/internal/store"
	"servox/internal/validate"
	"time"
)

const serviceProofOp = "servers.service-key.verify"

type serviceProofInspector interface {
	ServiceProofAllowed(netip.AddrPort) bool
	ServiceProofAccount() string
	VerifyServiceKey(context.Context, netip.AddrPort, sshx.HostKey, string, func(context.Context) error, func(context.Context, func(secrets.Secret) error) error) error
}

func (s *Service) serviceProofTarget(t *store.AuthTx, id int64, revision, fingerprint string, expected *inspectionEndpoint) (inspectionEndpoint, store.HostKeyTarget, store.ServiceKeyDraft, error) {
	target, row, _, e := s.inspectionTargetRecord(t, id, revision, expected)
	if e != nil {
		return target, row, store.ServiceKeyDraft{}, e
	}
	proof, ok := s.hostKeys.(serviceProofInspector)
	if !ok || target.Name != "" || !proof.ServiceProofAllowed(target.Address) || !validate.ServiceProofUser(proof.ServiceProofAccount()) {
		return target, row, store.ServiceKeyDraft{}, deny(403, "outbound_denied")
	}
	if row.Status == "host_key_mismatch" {
		return target, row, store.ServiceKeyDraft{}, deny(409, "host_key_mismatch")
	}
	_, draft, e := t.ServiceProofDraft(id, revision, fingerprint)
	return target, row, draft, e
}

func (s *Service) serviceKeyProofView(t *store.AuthTx, id int64, v store.ServiceKeyDraft) (store.ServiceKeyDraft, error) {
	proof, ok := s.hostKeys.(serviceProofInspector)
	if !ok || v.State != "local_only" {
		return v, nil
	}
	var e error
	v.LastProof, e = t.ServiceProofObservation(id, v, proof.ServiceProofAccount())
	if e != nil {
		return store.ServiceKeyDraft{}, e
	}
	_, _, _, e = s.serviceProofTarget(t, id, v.EndpointRevision, v.Fingerprint, nil)
	v.ProofAvailable = e == nil
	return v, nil
}

func proofInput(in Input) (string, string, string, error) {
	revision, ok := field(in.Identity, "endpoint_revision", "")
	if len(in.Identity) != 3 || !ok || !validate.EndpointRevision(revision) {
		return "", "", "", validation("invalid_json", "endpoint_revision")
	}
	name, ok := field(in.Identity, "confirm_name", "")
	if !ok || name == "" {
		return "", "", "", store.ErrInventoryConfirmation
	}
	fingerprint, ok := field(in.Identity, "expected_fingerprint", "")
	if !ok || !validate.HostFingerprint(fingerprint) {
		return "", "", "", validation("fingerprint_invalid", "expected_fingerprint")
	}
	return revision, name, fingerprint, nil
}

// VerifyServiceKeyProof checks one manually authorized service draft against
// its pinned literal target. No remote installation, channel or session is
// retained. Only the local signing computation runs in a short transaction.
func (s *Service) VerifyServiceKeyProof(ctx context.Context, session string, input func() (Input, error)) (Result, error) {
	return s.verifyServiceProof(ctx, session, input, serviceProofOp)
}

func (s *Service) VerifyServiceCandidateProof(ctx context.Context, session string, input func() (Input, error)) (Result, error) {
	return s.verifyServiceProof(ctx, session, input, candidateProofOp)
}

func (s *Service) verifyServiceProof(ctx context.Context, session string, input func() (Input, error), op string) (Result, error) {
	isCandidate := op == candidateProofOp
	var out Result
	if e := s.authorized(ctx, session, op, nil); e != nil {
		return out, e
	}
	in, inputErr := input()
	var id int64
	var revision, fingerprint string
	var target inspectionEndpoint
	var pin sshx.HostKey
	var public, createdAt, scope string
	var wanted store.CandidateExpectation
	var known bool
	e := s.authorized(ctx, session, op, func(t *store.AuthTx, a access) error {
		var valid bool
		id, valid = validate.ParseID(in.ID)
		if !valid {
			return store.ErrInventoryNotFound
		}
		var e error
		known, e = t.InventoryCardExists(id)
		if e != nil {
			return e
		}
		if inputErr != nil {
			return inputErr
		}
		var row store.HostKeyTarget
		started := "server.service_key_verify_started"
		if isCandidate {
			wanted, e = candidateInput(in, true)
			if e != nil {
				return e
			}
			revision, fingerprint = wanted.Revision, wanted.CandidateFingerprint
			target, row, scope, e = s.candidateScope(t, a, id, revision, nil)
			if e != nil {
				return e
			}
			_, candidate, err := t.CandidateProofTarget(id, wanted)
			if err != nil {
				return err
			}
			public, createdAt = candidate.PublicKey, candidate.CreatedAt
			wanted.CurrentCreatedAt, wanted.CandidateCreatedAt = candidate.CurrentCreatedAt, candidate.CreatedAt
			// A new explicit attempt retires any earlier promotion proof before
			// contacting the peer, even if the attempt later fails or disconnects.
			if wanted.Attempt, e = t.BeginCandidateProof(id, wanted); e != nil {
				return e
			}
			started = "server.service_key_candidate_verify_started"
		} else {
			var name string
			revision, name, fingerprint, e = proofInput(in)
			if e != nil {
				return e
			}
			var draft store.ServiceKeyDraft
			target, row, draft, e = s.serviceProofTarget(t, id, revision, fingerprint, nil)
			if e != nil {
				return e
			}
			if row.Name != name {
				return store.ErrInventoryConfirmation
			}
			public, createdAt = draft.PublicKey, draft.CreatedAt
		}
		pin = sshx.HostKey{Fingerprint: row.Pin.Fingerprint, KeyType: row.Pin.KeyType}
		if e = t.TouchSession(a.s.ID, a.now); e != nil {
			return e
		}
		return s.event(t, withTarget(ctx, "server", id), started, "ok", 0)
	})
	if known {
		markKnownHostKeyTarget(ctx, id, e == nil)
	}
	if e != nil {
		return out, e
	}
	inspector := s.hostKeys.(serviceProofInspector) // immutable startup capability verified above
	ioCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var preflight error
	var signed bool
	checkDraft := func(t *store.AuthTx, a access) error {
		if isCandidate {
			_, _, currentScope, e := s.candidateScope(t, a, id, revision, &target)
			if e != nil {
				return e
			}
			if currentScope != scope {
				return store.ErrInventoryConflict
			}
			_, _, e = t.CandidateProofTarget(id, wanted)
			return e
		}
		_, _, draft, e := s.serviceProofTarget(t, id, revision, fingerprint, &target)
		if e != nil {
			return e
		}
		if draft.PublicKey != public || draft.CreatedAt != createdAt {
			return store.ErrInventoryConflict
		}
		return nil
	}
	check := func(c context.Context) error {
		preflight = s.authorized(c, session, op, func(t *store.AuthTx, a access) error {
			return checkDraft(t, a)
		})
		return preflight
	}
	if e = check(ioCtx); e != nil {
		return out, e
	}
	proofErr := inspector.VerifyServiceKey(ioCtx, target.Address, pin, public, check, func(c context.Context, sign func(secrets.Secret) error) error {
		preflight = s.authorized(c, session, op, func(t *store.AuthTx, a access) error {
			if e := checkDraft(t, a); e != nil {
				return e
			}
			if isCandidate {
				return t.WithCandidateProofSeed(id, wanted, s.key, sign)
			}
			return t.WithServiceProofSeed(id, revision, fingerprint, s.key, sign)
		})
		signed = preflight == nil
		return preflight
	})
	if preflight != nil {
		return out, preflight
	}
	if proofErr == nil && (!signed || ioCtx.Err() != nil) {
		proofErr = sshx.ErrAccessRejected
	}
	var rejected error
	e = s.authorized(ctx, session, op, func(t *store.AuthTx, a access) error {
		if e := checkDraft(t, a); e != nil {
			return e
		}
		switch {
		case errors.Is(proofErr, sshx.ErrPinnedKeyMismatch):
			changed, e := t.FlagHostKeyMismatch(id, revision)
			if e != nil {
				return e
			}
			if changed {
				if e = s.event(t, withTarget(ctx, "server", id), "server.host_key_changed", "error", 409); e != nil {
					return e
				}
			}
			rejected = deny(409, "host_key_mismatch")
			return s.event(t, withTarget(ctx, "server", id), "", "error", 409)
		case errors.Is(proofErr, sshx.ErrAccessLimited):
			return &Fault{Status: 429, Code: "rate_limited", RetryAfter: 300}
		case proofErr != nil && !errors.Is(proofErr, sshx.ErrAccessRejected):
			return inspectionFailure(proofErr)
		}
		if isCandidate {
			if e := t.RecordCandidateProof(id, wanted, scope, proofErr == nil, a.now); e != nil {
				return e
			}
			v, e := t.ServiceCandidate(id, scope, a.now)
			if e != nil {
				return e
			}
			out.Data = v
		} else {
			v, e := t.RecordServiceProof(id, revision, fingerprint, inspector.ServiceProofAccount(), proofErr == nil, a.now)
			if e != nil {
				return e
			}
			out.Data = v
		}
		result := "ok"
		if proofErr != nil {
			result = "error"
		}
		// 200 means the historical observation committed, not that authentication
		// worked; the explicit outcome distinguishes verified and unconfirmed.
		return s.event(t, withTarget(ctx, "server", id), "", result, 200)
	})
	if e != nil {
		return Result{}, e
	}
	if rejected != nil {
		markTerminalAuditCommitted(ctx)
		return Result{}, rejected
	}
	return out, nil
}
