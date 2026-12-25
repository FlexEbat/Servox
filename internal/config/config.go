// Package config validates the environment before opening storage or listening.
package config

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"servox/internal/validate"
	"slices"
	"strconv"
	"strings"
)

type Config struct {
	ServiceUser, AnsibleBin, AnsibleSandbox, MasterKeyFile string
	OutboundAllowPrivate                                   bool
	DataDir, Listen, BaseURL, TLSCert, TLSKey              string
	BehindProxy, AllowInsecureHTTP                         bool
	TrustedProxies                                         []netip.Prefix
	HostKeyTargets, HostFactsTargets, ServiceProofTargets  []netip.AddrPort
	HostKeyNames                                           map[string]netip.AddrPort
	MaxBodyBytes                                           int64
	JobsMaxParallel                                        int
	LogLevel                                               slog.Level
	LogFormat                                              string
}

// DataDirectory is shared by the server and offline storage commands.
func DataDirectory(get func(string) string) (string, error) {
	name := get("SERVOX_DATA_DIR")
	if name == "" {
		name = "/var/lib/servox"
	}
	if !filepath.IsAbs(name) {
		return "", fmt.Errorf("SERVOX_DATA_DIR: must be an absolute path")
	}
	return name, nil
}

// Load reads configuration through a caller-supplied lookup. Secret key bytes never enter Config.
func Load(get func(string) string) (Config, error) {
	def := func(k, d string) string {
		if v := get(k); v != "" {
			return v
		}
		return d
	}
	fail := func(k, s string) (Config, error) { return Config{}, fmt.Errorf("%s: %s", k, s) }
	dir, dirErr := DataDirectory(get)
	if dirErr != nil {
		return Config{}, dirErr
	}
	c := Config{DataDir: dir, Listen: def("SERVOX_LISTEN", "127.0.0.1:8080"), BaseURL: get("SERVOX_BASE_URL"), TLSCert: get("SERVOX_TLS_CERT"), TLSKey: get("SERVOX_TLS_KEY"), LogFormat: def("SERVOX_LOG_FORMAT", "json")}
	host, port, err := net.SplitHostPort(c.Listen)
	if err != nil || (host != "" && !validHost(host)) {
		return fail("SERVOX_LISTEN", "expected host:port")
	}
	if _, ok := decimal(port, 65535); !ok {
		return fail("SERVOX_LISTEN", "port must be 1..65535")
	}
	loop := strings.EqualFold(host, "localhost")
	if ip, e := netip.ParseAddr(host); e == nil {
		loop = ip.Unmap().IsLoopback()
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return fail("SERVOX_TLS_CERT/SERVOX_TLS_KEY", "both paths are required for TLS")
	}
	flag := func(k string) (bool, error) {
		switch def(k, "0") {
		case "0":
			return false, nil
		case "1":
			return true, nil
		default:
			return false, fmt.Errorf("%s: expected 0 or 1", k)
		}
	}
	if c.BehindProxy, err = flag("SERVOX_BEHIND_PROXY"); err != nil {
		return Config{}, err
	}
	if c.AllowInsecureHTTP, err = flag("SERVOX_ALLOW_INSECURE_HTTP"); err != nil {
		return Config{}, err
	}
	c.ServiceUser = def("SERVOX_SERVICE_USER", "servox")
	c.AnsibleBin = get("SERVOX_ANSIBLE_BIN")
	c.AnsibleSandbox = def("SERVOX_ANSIBLE_SANDBOX", "auto")
	c.MasterKeyFile = get("SERVOX_MASTER_KEY_FILE")
	switch c.AnsibleSandbox {
	case "auto", "required", "off":
	default:
		return fail("SERVOX_ANSIBLE_SANDBOX", "expected auto, required or off")
	}
	if c.OutboundAllowPrivate, err = flag("SERVOX_OUTBOUND_ALLOW_PRIVATE"); err != nil {
		return Config{}, err
	}
	if strings.ContainsAny(c.ServiceUser, "/\\:\x00\r\n\t ") || strings.HasPrefix(c.ServiceUser, "-") {
		return fail("SERVOX_SERVICE_USER", "invalid account name")
	}
	if v := get("SERVOX_HOSTKEY_TARGETS"); v != "" {
		entries := strings.Split(v, ",")
		if len(entries) > 16 {
			return fail("SERVOX_HOSTKEY_TARGETS", "at most 16 exact private or loopback IP endpoints")
		}
		seen := map[netip.AddrPort]bool{}
		for _, raw := range entries {
			entry := strings.TrimSpace(raw)
			ap, e := netip.ParseAddrPort(entry)
			valid, ok := validate.ExactHostKeyTarget(ap.Addr().String(), int(ap.Port()))
			if e != nil || !ok || valid.String() != entry || seen[valid] {
				return fail("SERVOX_HOSTKEY_TARGETS", "expected unique canonical private or loopback IP:port")
			}
			seen[valid] = true
			c.HostKeyTargets = append(c.HostKeyTargets, valid)
		}
	}
	if v := get("SERVOX_FACTS_TARGETS"); v != "" {
		entries := strings.Split(v, ",")
		if len(entries) > 16 {
			return fail("SERVOX_FACTS_TARGETS", "at most 16 exact already allowed endpoints")
		}
		for _, raw := range entries {
			entry := strings.TrimSpace(raw)
			ap, e := netip.ParseAddrPort(entry)
			if e != nil || ap.String() != entry || !slices.Contains(c.HostKeyTargets, ap) || slices.Contains(c.HostFactsTargets, ap) {
				return fail("SERVOX_FACTS_TARGETS", "expected unique subset of SERVOX_HOSTKEY_TARGETS")
			}
			c.HostFactsTargets = append(c.HostFactsTargets, ap)
		}
	}
	if v := get("SERVOX_SERVICE_VERIFY_TARGETS"); v != "" {
		if !validate.ServiceProofUser(c.ServiceUser) {
			return fail("SERVOX_SERVICE_USER", "expected dedicated non-root service account")
		}
		entries := strings.Split(v, ",")
		if len(entries) > 16 {
			return fail("SERVOX_SERVICE_VERIFY_TARGETS", "at most 16 exact already allowed endpoints")
		}
		for _, raw := range entries {
			entry := strings.TrimSpace(raw)
			ap, e := netip.ParseAddrPort(entry)
			if e != nil || ap.String() != entry || !slices.Contains(c.HostKeyTargets, ap) || slices.Contains(c.ServiceProofTargets, ap) {
				return fail("SERVOX_SERVICE_VERIFY_TARGETS", "expected unique subset of SERVOX_HOSTKEY_TARGETS")
			}
			c.ServiceProofTargets = append(c.ServiceProofTargets, ap)
		}
	}
	if v := get("SERVOX_HOSTKEY_NAMES"); v != "" {
		var e error
		c.HostKeyNames, e = hostKeyNames(v, c.HostKeyTargets)
		if e != nil {
			return fail("SERVOX_HOSTKEY_NAMES", "expected unique canonical DNS name:port=allowed IP:port")
		}
	}
	if v := get("SERVOX_TRUSTED_PROXIES"); v != "" {
		for _, s := range strings.Split(v, ",") {
			p, e := netip.ParsePrefix(strings.TrimSpace(s))
			if e != nil {
				return fail("SERVOX_TRUSTED_PROXIES", "invalid CIDR")
			}
			c.TrustedProxies = append(c.TrustedProxies, p.Masked())
		}
	}
	if !loop && c.TLSCert == "" && !c.BehindProxy && !c.AllowInsecureHTTP {
		return fail("SERVOX_LISTEN", "non-loopback HTTP requires TLS, a reverse proxy, or explicit insecure mode")
	}
	if !loop && c.BaseURL == "" {
		return fail("SERVOX_BASE_URL", "required for non-loopback listen addresses")
	}
	if c.BaseURL != "" {
		origin, ok := CanonicalOrigin(strings.TrimSuffix(c.BaseURL, "/"))
		if !ok {
			return fail("SERVOX_BASE_URL", "expected a valid HTTP(S) origin")
		}
		if (c.BehindProxy || c.TLSCert != "") && !strings.HasPrefix(origin, "https://") {
			return fail("SERVOX_BASE_URL", "expected HTTPS when using TLS or a TLS-terminating proxy")
		}
		c.BaseURL = origin
	}
	for _, s := range []struct {
		k, fallback string
		max         int64
		dst         func(int64)
	}{
		{"SERVOX_MAX_BODY_BYTES", "1048576", 1<<63 - 1, func(n int64) { c.MaxBodyBytes = n }},
		{"SERVOX_JOBS_MAX_PARALLEL", "50", 50, func(n int64) { c.JobsMaxParallel = int(n) }},
	} {
		n, ok := decimal(def(s.k, s.fallback), s.max)
		if !ok {
			return fail(s.k, "invalid positive limit")
		}
		s.dst(n)
	}
	if c.LogFormat != "json" && c.LogFormat != "text" {
		return fail("SERVOX_LOG_FORMAT", "expected json or text")
	}
	switch def("SERVOX_LOG_LEVEL", "info") {
	case "debug":
		c.LogLevel = slog.LevelDebug
	case "info":
		c.LogLevel = slog.LevelInfo
	case "warn":
		c.LogLevel = slog.LevelWarn
	case "error":
		c.LogLevel = slog.LevelError
	default:
		return fail("SERVOX_LOG_LEVEL", "expected debug, info, warn or error")
	}
	return c, nil
}

// CanonicalOrigin validates a serialized HTTP(S) origin. It compares hosts as
// hosts, not DNS aliases: a nondefault port, a different scheme or hostname,
// and even a trailing dot in a DNS name remain separate origins.
func CanonicalOrigin(raw string) (string, bool) {
	if strings.ContainsAny(raw, "?#") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Path != "" || u.Opaque != "" || u.Host == "" || strings.HasSuffix(u.Host, ":") {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if !validHost(host) {
		return "", false
	}
	ip, ipErr := netip.ParseAddr(host)
	if strings.HasPrefix(u.Host, "[") {
		if ipErr != nil || !ip.Is6() || ip.Zone() != "" {
			return "", false
		}
		host = "[" + ip.String() + "]"
	} else if strings.Contains(host, ":") {
		return "", false // servox-cov:uncovered: Supported net/url defaults reject unbracketed IPv6 before this defense-in-depth check.
	}
	if p := u.Port(); p != "" {
		n, ok := decimal(p, 65535)
		if !ok {
			return "", false
		}
		defaultPort := int64(80)
		if scheme == "https" {
			defaultPort = 443
		}
		if n != defaultPort {
			host += ":" + strconv.FormatInt(n, 10)
		}
	}
	return scheme + "://" + host, true
}
func decimal(s string, max int64) (int64, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, e := strconv.ParseInt(s, 10, 64)
	return n, e == nil && n > 0 && n <= max
}
func validHost(host string) bool {
	if _, e := netip.ParseAddr(host); e == nil {
		return true
	}
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			switch {
			case b == '-', b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
				continue
			default:
				return false
			}
		}
	}
	return true
}
