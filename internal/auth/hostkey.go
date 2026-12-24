package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"servox/internal/sshx"
	"servox/internal/store"
	"servox/internal/validate"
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
func (s *Service) inspectionTarget(t *store.AuthTx, id int64) (netip.AddrPort, error) {
	host, port, e := t.InventoryHostKeyTarget(id)
	if e != nil {
		return netip.AddrPort{}, e
	}
	target, ok := validate.ExactHostKeyTarget(host, port)
	if !ok || !s.hostKeys.Allowed(target) {
		return netip.AddrPort{}, deny(403, "outbound_denied")
	}
	raw, e := t.Setting("ssh.deny_cidrs")
	if e != nil {
		return netip.AddrPort{}, e
	}
	var denies []string
	if json.Unmarshal([]byte(raw), &denies) != nil || denies == nil {
		return netip.AddrPort{}, deny(403, "outbound_denied")
	}
	list, ok := canonicalCIDRs(denies)
	if !ok || len(list) > 0 && permittedIP(list, target.Addr().String()) {
		return netip.AddrPort{}, deny(403, "outbound_denied")
	}
	return target, nil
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
// No transaction spans network I/O. No proof becomes a trust decision.
func (s *Service) CheckHostKey(ctx context.Context, session string, input func() (Input, error)) (Result, error) {
	const op = "servers.hostkey"
	var out Result
	if e := s.authorized(ctx, session, op, nil); e != nil {
		return out, e
	}
	in, inputErr := input()
	var id int64
	var target netip.AddrPort
	e := s.authorized(ctx, session, op, func(t *store.AuthTx, a access) error {
		if inputErr != nil {
			return inputErr
		}
		raw, valid := field(in.Identity, "server_id", "")
		var ok bool
		id, ok = validate.ParseID(raw)
		if !valid || !ok || len(in.Identity) != 1 {
			return validation("server_id_invalid", "server_id")
		}
		var e error
		target, e = s.inspectionTarget(t, id)
		if e != nil {
			return e
		}
		if e = t.TouchSession(a.s.ID, a.now); e != nil {
			return e
		}
		return s.event(t, withTarget(ctx, "server", id), "server.hostkey_check_started", "ok", 0)
	})
	if e != nil {
		return out, e
	}
	proof, proofErr := s.hostKeys.Inspect(ctx, target)
	e = s.authorized(ctx, session, op, func(t *store.AuthTx, _ access) error {
		current, e := s.inspectionTarget(t, id)
		if e != nil {
			return e
		}
		if current != target {
			return deny(409, "conflict_state")
		}
		if proofErr != nil {
			return inspectionFailure(proofErr)
		}
		return s.event(t, withTarget(ctx, "server", id), "", "ok", 0)
	})
	if e != nil {
		return out, e
	}
	out.Data = proof
	return out, nil
}
