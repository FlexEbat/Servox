package validate

import (
	"net/netip"
	"regexp"
	"strings"
	"unicode"
)

// ExactHostKeyTarget has no DNS resolution or alternative address syntax.
// Private/loopback literal addresses must still match an owner-set exact endpoint.
func ExactHostKeyTarget(host string, port int) (netip.AddrPort, bool) {
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || ip.String() != host ||
		(!ip.IsPrivate() && !ip.IsLoopback()) || ip.String() == "fd00:ec2::254" || port < 1 || port > 65535 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip, uint16(port)), true
}

var (
	revisionDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
	releaseVersion = regexp.MustCompile(`^[0-9]{1,6}(\.[0-9]{1,6}){0,3}$`)
	kernelRelease  = regexp.MustCompile(`^[0-9]{1,6}(\.[0-9]{1,6}){1,3}([+_.-][A-Za-z0-9]{1,16}){0,6}$`)
)

// RecordedFact only displays a bounded, structured historical fact. Never
// route peer diagnostics or arbitrary free text through the facts projection.
func RecordedFact(field, raw string) string {
	if len(raw) > 512 {
		return ""
	}
	v := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, SafeDisplay(raw))
	switch field {
	case "os_id":
		switch v {
		case "debian", "ubuntu", "rocky", "almalinux", "rhel", "centos", "fedora", "alpine", "arch", "opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles", "amzn", "linuxmint", "ol", "raspbian":
			return v
		}
	case "arch":
		switch v {
		case "x86_64", "amd64", "aarch64", "arm64", "armv7l", "armv6l", "i386", "i486", "i586", "i686", "ppc64le", "s390x", "riscv64":
			return v
		}
	case "os_version":
		if releaseVersion.MatchString(v) {
			return v
		}
	case "kernel":
		if len(v) <= 64 && kernelRelease.MatchString(v) {
			return v
		}
	}
	return ""
}

// EndpointRevision validates the opaque detail snapshot, not an address or credential.
func EndpointRevision(raw string) bool { return revisionDigest.MatchString(raw) }
