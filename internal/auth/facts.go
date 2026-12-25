package auth

import (
	"context"
	"errors"
	"net/netip"
	"servox/internal/sshx"
	"servox/internal/store"
	"servox/internal/validate"
	"time"
)

const factsOp = "servers.facts.inspect"

type factsInspector interface {
	FactsAllowed(netip.AddrPort) bool
	InspectFacts(context.Context, netip.AddrPort, sshx.HostKey, sshx.AccessCredentials, func(context.Context) error, func(context.Context) error) (validate.HostFacts, error)
}

func (s *Service) factsTarget(t *store.AuthTx, id int64, revision string, expected *inspectionEndpoint) (inspectionEndpoint, store.HostKeyTarget, bool, error) {
	target, row, known, e := s.inspectionTargetRecord(t, id, revision, expected)
	if e != nil {
		return target, store.HostKeyTarget{}, known, e
	}
	f, ok := s.hostKeys.(factsInspector)
	if !ok || target.Name != "" || !f.FactsAllowed(target.Address) {
		return target, store.HostKeyTarget{}, known, deny(403, "outbound_denied")
	}
	if row.Pin.Fingerprint == "" {
		return target, row, known, deny(409, "conflict_state")
	}
	if row.Status == "host_key_mismatch" {
		return target, row, known, deny(409, "host_key_mismatch")
	}
	return target, row, known, nil
}
func (s *Service) factsAvailable(t *store.AuthTx, a access, rec store.InventoryDetail) bool {
	if a.u.Role != store.RoleAdmin || a.restricted() || !rec.InventoryOnly || rec.HostKey.Fingerprint == "" || rec.Status == "host_key_mismatch" {
		return false
	}
	addr, ok := validate.ExactHostKeyTarget(rec.Host, rec.Port)
	f, allowed := s.hostKeys.(factsInspector)
	if !ok || !allowed || !f.FactsAllowed(addr) {
		return false
	}
	_, _, _, e := s.factsTarget(t, rec.ID, rec.EndpointRevision, nil)
	return e == nil
}

// InspectServerFacts is explicit, independently opted-in, one-time read-only
// observation on an already pinned literal endpoint. No transaction spans SSH.
func (s *Service) InspectServerFacts(ctx context.Context, session string, input func() (Input, error)) (Result, error) {
	var out Result
	if e := s.authorized(ctx, session, factsOp, nil); e != nil {
		return out, e
	}
	in, inputErr := input()
	defer func() {
		for _, raw := range in.Identity {
			clear(raw)
		}
	}()
	var id int64
	var revision string
	var creds sshx.AccessCredentials
	defer func() { creds.Secret.Wipe(); creds.Passphrase.Wipe() }()
	var target inspectionEndpoint
	var pin sshx.HostKey
	var known bool
	e := s.authorized(ctx, session, factsOp, func(t *store.AuthTx, a access) error {
		if inputErr != nil {
			return inputErr
		}
		var e error
		id, revision, creds, e = parseAccessInput(in)
		if e != nil {
			return e
		}
		var row store.HostKeyTarget
		target, row, known, e = s.factsTarget(t, id, revision, nil)
		if e != nil {
			return e
		}
		pin = sshx.HostKey{Fingerprint: row.Pin.Fingerprint, KeyType: row.Pin.KeyType}
		if e = t.TouchSession(a.s.ID, a.now); e != nil {
			return e
		}
		return s.event(t, withTarget(ctx, "server", id), "server.facts_inspect_started", "ok", 0)
	})
	if known {
		markKnownHostKeyTarget(ctx, id, e == nil)
	}
	if e != nil {
		return out, e
	}
	inspector := s.hostKeys.(factsInspector) // the immutable startup capability was checked in factsTarget
	ioCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	check := func(c context.Context) error {
		return s.authorized(c, session, factsOp, func(t *store.AuthTx, _ access) error { _, _, _, e := s.factsTarget(t, id, revision, &target); return e })
	}
	if e = check(ioCtx); e != nil {
		return out, e
	}
	var preflight error
	var channelAuthorized bool
	facts, proofErr := inspector.InspectFacts(ioCtx, target.Address, pin, creds, func(c context.Context) error { preflight = check(c); return preflight }, func(c context.Context) error {
		preflight = check(c)
		channelAuthorized = preflight == nil
		return preflight
	})
	creds.Secret.Wipe()
	creds.Passphrase.Wipe()
	if preflight != nil {
		return out, preflight
	}
	if proofErr == nil && (!channelAuthorized || ioCtx.Err() != nil || !facts.Valid()) {
		proofErr = sshx.ErrFactsCheck
	}
	var rejected error
	e = s.authorized(ctx, session, factsOp, func(t *store.AuthTx, a access) error {
		if _, _, _, e := s.factsTarget(t, id, revision, &target); e != nil {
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
		case errors.Is(proofErr, sshx.ErrAccessCredential):
			return validation("credential_invalid", "")
		case errors.Is(proofErr, sshx.ErrAccessLimited):
			return &Fault{Status: 429, Code: "rate_limited", RetryAfter: 300}
		case errors.Is(proofErr, sshx.ErrAccessRejected):
			return deny(502, "auth_failed")
		case errors.Is(proofErr, sshx.ErrFactsCheck):
			return deny(502, "facts_check_failed")
		case proofErr != nil:
			return inspectionFailure(proofErr)
		}
		v, e := t.RecordInventoryFacts(id, revision, facts, a.now)
		if e != nil {
			return e
		}
		out.Data = v
		return s.event(t, withTarget(ctx, "server", id), "", "ok", 0)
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
