package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"servox/internal/sshx"
	"servox/internal/store"
	"servox/internal/validate"
	"strconv"
	"time"
)

type hostKeyInspector interface {
	Allowed(netip.AddrPort) bool
	Inspect(context.Context, netip.AddrPort) (sshx.HostKey, error)
}

// ConfigureHostKeys is called only during construction, before requests start.
// The environment supplies a strict allowlist, never HTTP input.
func (s *Service) ConfigureHostKeys(targets []netip.AddrPort) {
	s.hostKeys = sshx.NewInspector(targets)
}
func (s *Service) inspectionTarget(t *store.AuthTx, id int64, revision string, expected *inspectionEndpoint) (inspectionEndpoint, bool, error) {
	record, e := t.InventoryHostKeyTarget(id)
	if e != nil {
		return inspectionEndpoint{}, errors.Is(e, store.ErrInventoryConflict), e
	}
	address, ok := validate.ExactHostKeyTarget(record.Host, record.Port)
	target := inspectionEndpoint{Address: address}
	if !ok && validate.HostKeyDNSName(record.Host) {
		target.Address, ok = s.hostNames.targets[net.JoinHostPort(record.Host, strconv.Itoa(record.Port))]
		target.Name = record.Host
	}
	if record.Revision != revision || expected != nil && target != *expected {
		return inspectionEndpoint{}, true, deny(409, "conflict_state")
	}
	if !ok || !s.hostKeys.Allowed(target.Address) {
		return inspectionEndpoint{}, true, deny(403, "outbound_denied")
	}
	raw, e := t.Setting("ssh.deny_cidrs")
	if e != nil {
		return inspectionEndpoint{}, true, e
	}
	var denies []string
	if json.Unmarshal([]byte(raw), &denies) != nil || denies == nil {
		return inspectionEndpoint{}, true, deny(403, "outbound_denied")
	}
	list, ok := canonicalCIDRs(denies)
	if !ok || len(list) > 0 && permittedIP(list, target.Address.Addr().String()) {
		return inspectionEndpoint{}, true, deny(403, "outbound_denied")
	}
	return target, true, nil
}
func inspectionFailure(e error) error {
	switch {
	case errors.Is(e, sshx.ErrHostKeyDenied):
		return deny(403, "outbound_denied")
	case errors.Is(e, sshx.ErrHostKeyBusy):
		return &Fault{Status: 429, Code: "rate_limited", RetryAfter: 10}
	default:
		return deny(502, "hostkey_check_failed")
	}
}

// CheckHostKey records intent before the single connection, then rechecks
// the account, policy and original card before releasing a public fingerprint.
// No transaction spans network I/O. An observation never becomes a trust decision.
func (s *Service) CheckHostKey(ctx context.Context, session string, input func() (Input, error)) (Result, error) {
	const op = "servers.hostkey"
	var out Result
	if e := s.authorized(ctx, session, op, nil); e != nil {
		return out, e
	}
	in, inputErr := input()
	var id int64
	var target inspectionEndpoint
	var revision string
	var known bool
	e := s.authorized(ctx, session, op, func(t *store.AuthTx, a access) error {
		if inputErr != nil {
			return inputErr
		}
		raw, valid := field(in.Identity, "server_id", "")
		var ok bool
		id, ok = validate.ParseID(raw)
		if !valid || !ok {
			return validation("server_id_invalid", "server_id")
		}
		revision, valid = field(in.Identity, "endpoint_revision", "")
		if !valid || !validate.EndpointRevision(revision) || len(in.Identity) != 2 {
			return validation("invalid_json", "endpoint_revision")
		}
		var e error
		target, known, e = s.inspectionTarget(t, id, revision, nil)
		if e != nil {
			return e
		}
		if e = t.TouchSession(a.s.ID, a.now); e != nil {
			return e
		}
		return s.event(t, withTarget(ctx, "server", id), "server.hostkey_check_started", "ok", 0)
	})
	if known {
		markKnownHostKeyTarget(ctx, id, e == nil)
	}
	if e != nil {
		return out, e
	}
	ioCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if e = s.resolveForInspection(ioCtx, session, op, id, revision, target); e != nil {
		return out, e
	}
	proof, proofErr := s.hostKeys.Inspect(ioCtx, target.Address)
	e = s.authorized(ctx, session, op, func(t *store.AuthTx, _ access) error {
		_, _, e := s.inspectionTarget(t, id, revision, &target)
		if e != nil {
			return e
		}
		if proofErr != nil {
			return inspectionFailure(proofErr)
		}
		mismatch, e := t.ObserveHostKey(id, revision, proof.Fingerprint, proof.KeyType)
		if e != nil {
			return e
		}
		if mismatch {
			if e = s.event(t, withTarget(ctx, "server", id), "server.host_key_changed", "error", 409); e != nil {
				return e
			}
		}
		return s.event(t, withTarget(ctx, "server", id), "", "ok", 0)
	})
	if e != nil {
		return out, e
	}
	out.Data = proof
	return out, nil
}
