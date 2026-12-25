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
	InspectKeys(context.Context, netip.AddrPort, string, func(context.Context) error) ([]sshx.HostKey, error)
}

// ConfigureHostKeys is called only during construction, before requests start.
// The environment supplies a strict allowlist, never HTTP input.
func (s *Service) ConfigureHostKeys(targets []netip.AddrPort, facts ...netip.AddrPort) {
	s.hostKeys = sshx.NewInspector(targets, facts...)
}

// ConfigureHostKeyCapabilities is called only at startup. Service proof has
// its own exact allowlist and fixed dedicated account.
func (s *Service) ConfigureHostKeyCapabilities(targets, facts, proof []netip.AddrPort, user string) {
	s.hostKeys = sshx.NewInspectorWithServiceProof(targets, facts, proof, user)
}
func (s *Service) inspectionTarget(t *store.AuthTx, id int64, revision string, expected *inspectionEndpoint) (inspectionEndpoint, bool, error) {
	target, _, known, e := s.inspectionTargetRecord(t, id, revision, expected)
	return target, known, e
}
func (s *Service) inspectionTargetRecord(t *store.AuthTx, id int64, revision string, expected *inspectionEndpoint) (inspectionEndpoint, store.HostKeyTarget, bool, error) {
	record, e := t.InventoryHostKeyTarget(id)
	if e != nil {
		return inspectionEndpoint{}, record, errors.Is(e, store.ErrInventoryConflict), e
	}
	address, ok := validate.ExactHostKeyTarget(record.Host, record.Port)
	target := inspectionEndpoint{Address: address}
	if !ok && validate.HostKeyDNSName(record.Host) {
		target.Address, ok = s.hostNames.targets[net.JoinHostPort(record.Host, strconv.Itoa(record.Port))]
		target.Name = record.Host
	}
	if record.Revision != revision || expected != nil && target != *expected {
		return inspectionEndpoint{}, record, true, deny(409, "conflict_state")
	}
	if !ok || !s.hostKeys.Allowed(target.Address) {
		return inspectionEndpoint{}, record, true, deny(403, "outbound_denied")
	}
	raw, e := t.Setting("ssh.deny_cidrs")
	if e != nil {
		return inspectionEndpoint{}, record, true, e
	}
	var denies []string
	if json.Unmarshal([]byte(raw), &denies) != nil || denies == nil {
		return inspectionEndpoint{}, record, true, deny(403, "outbound_denied")
	}
	list, ok := canonicalCIDRs(denies)
	if !ok || len(list) > 0 && permittedIP(list, target.Address.Addr().String()) {
		return inspectionEndpoint{}, record, true, deny(403, "outbound_denied")
	}
	return target, record, true, nil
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

type hostKeyList struct {
	sshx.HostKey
	Keys []sshx.HostKey `json:"keys"`
}

// inspectProofs shares one deadline and one DNS lease across the exact
// endpoint's probes. Keep authorization/SQLite errors distinct from fixed
// transport failures, and never return a partial observation.
func (s *Service) inspectProofs(ctx context.Context, session, op string, id int64, revision string, target inspectionEndpoint, kind string) ([]sshx.HostKey, error) {
	ioCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	release, e := s.inspectionNameLease(target)
	if e != nil {
		return nil, e
	}
	defer release()
	var preflight error
	proofs, e := s.hostKeys.InspectKeys(ioCtx, target.Address, kind, func(c context.Context) error {
		preflight = s.checkInspectionEndpoint(c, session, op, id, revision, target)
		return preflight
	})
	if preflight != nil {
		return nil, preflight
	}
	if kind != "" && errors.Is(e, sshx.ErrHostKeyAbsent) {
		// Do not release even a fixed selected-type absence result after
		// authorization or the selected committed card has changed.
		if e := s.authorized(ctx, session, op, func(t *store.AuthTx, _ access) error {
			_, _, e := s.inspectionTarget(t, id, revision, &target)
			return e
		}); e != nil {
			return nil, e
		}
		return nil, deny(409, "host_key_mismatch")
	}
	if e != nil || ioCtx.Err() != nil || len(proofs) == 0 || kind != "" && (len(proofs) != 1 || proofs[0].KeyType != kind) {
		return nil, inspectionFailure(e)
	}
	return proofs, nil
}

// CheckHostKey records intent before the bounded public proof list, then rechecks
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
	proofs, e := s.inspectProofs(ctx, session, op, id, revision, target, "")
	if e != nil {
		return out, e
	}
	e = s.authorized(ctx, session, op, func(t *store.AuthTx, _ access) error {
		_, _, e := s.inspectionTarget(t, id, revision, &target)
		if e != nil {
			return e
		}
		pins := make([]store.HostKeyPin, 0, len(proofs))
		for _, proof := range proofs {
			pins = append(pins, store.HostKeyPin{Fingerprint: proof.Fingerprint, KeyType: proof.KeyType})
		}
		mismatch, e := t.ObserveHostKeys(id, revision, pins)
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
	out.Data = hostKeyList{HostKey: proofs[0], Keys: proofs}
	return out, nil
}
