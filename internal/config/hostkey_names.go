package config

import (
	"errors"
	"net"
	"net/netip"
	"servox/internal/validate"
	"slices"
	"strconv"
	"strings"
)

func hostKeyNames(raw string, allowed []netip.AddrPort) (map[string]netip.AddrPort, error) {
	bad := errors.New("invalid host-key name policy")
	entries := strings.Split(raw, ",")
	if len(entries) > 16 {
		return nil, bad
	}
	names := make(map[string]netip.AddrPort, len(entries))
	for _, entry := range entries {
		name, addr, ok := strings.Cut(strings.TrimSpace(entry), "=")
		host, port, e := net.SplitHostPort(name)
		target, pe := netip.ParseAddrPort(addr)
		if !ok || e != nil || pe != nil || !validate.HostKeyDNSName(host) || name != net.JoinHostPort(host, port) || target.String() != addr || port != strconv.Itoa(int(target.Port())) || !slices.Contains(allowed, target) {
			return nil, bad
		}
		if _, exists := names[name]; exists {
			return nil, bad
		}
		names[name] = target
	}
	return names, nil
}
