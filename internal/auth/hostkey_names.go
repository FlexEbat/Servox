package auth

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"servox/internal/store"
	"sync"
	"time"
)

type inspectionEndpoint struct {
	Address netip.AddrPort
	Name    string
}
type nameResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}
type hostNamePolicy struct {
	targets  map[string]netip.AddrPort
	resolver nameResolver
	mu       sync.Mutex
	next     time.Time
}

// ConfigureHostKeyNames is startup-only and receives exact mappings that the
// configuration parser verified against independently allowed numeric pairs.
func (s *Service) ConfigureHostKeyNames(names map[string]netip.AddrPort) {
	s.hostNames.targets = maps.Clone(names)
	s.hostNames.resolver = net.DefaultResolver
}

func (s *Service) resolveForInspection(ctx context.Context, session, op string, id int64, revision string, target inspectionEndpoint) error {
	if target.Name == "" {
		return nil
	}
	p := &s.hostNames
	if p.resolver == nil {
		return deny(403, "outbound_denied")
	}
	if !p.mu.TryLock() {
		return &Fault{Status: 429, Code: "rate_limited", RetryAfter: 10}
	}
	defer p.mu.Unlock()
	if time.Now().Before(p.next) {
		return &Fault{Status: 429, Code: "rate_limited", RetryAfter: 10}
	}
	defer func() { p.next = time.Now().Add(10 * time.Second) }()
	lookup, cancel := context.WithTimeout(ctx, 2*time.Second)
	addresses, e := p.resolver.LookupNetIP(lookup, "ip", target.Name+".")
	onTime := lookup.Err() == nil
	cancel()
	matches := onTime && e == nil && len(addresses) > 0 && len(addresses) <= 16
	for _, a := range addresses {
		if a != target.Address.Addr() {
			matches = false
		}
	}
	// Reauthorize and recheck the committed snapshot/policy after resolution,
	// before handing the numeric endpoint to the SSH boundary. Resolver data
	// does not supply the dial address and must never appear in audit or response.
	e = s.authorized(ctx, session, op, func(t *store.AuthTx, _ access) error {
		if _, _, e := s.inspectionTarget(t, id, revision, &target); e != nil {
			return e
		}
		if !matches {
			if e := t.RecordDNSOffline(id, revision); e != nil {
				return e
			}
			// The recorded observation and its fixed terminal event are
			// inseparable. A failed audit write rolls the status change back.
			return s.event(t, withTarget(ctx, "server", id), "", "error", 502)
		}
		return nil
	})
	if e != nil {
		return e
	}
	if !matches {
		markTerminalAuditCommitted(ctx)
		return deny(502, "unreachable")
	}
	return nil
}
