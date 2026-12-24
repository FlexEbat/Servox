package validate

import (
	"net/netip"
	"strings"
	"testing"
)

func TestHostKeyExactTarget(t *testing.T) {
	for _, tc := range []struct {
		host string
		port int
		ok   bool
	}{
		{"127.0.0.1", 22, true}, {"10.2.3.4", 2222, true}, {"192.168.10.1", 65535, true}, {"172.16.0.1", 1, true}, {"::1", 22, true}, {"fd00::7", 23, true},
		{"", 22, false}, {"host.invalid", 22, false}, {"localhost", 22, false}, {"[::1]", 22, false}, {"0.0.0.0", 22, false}, {"::", 22, false}, {"169.254.169.254", 22, false}, {"fe80::1", 22, false}, {"fd00:ec2::254", 22, false}, {"fe80::1%lo", 22, false}, {"fd00::7%eth0", 22, false}, {"::1%lo", 22, false}, {"224.0.0.1", 22, false}, {"8.8.8.8", 22, false}, {"192.0.2.1", 22, false}, {"::ffff:127.0.0.1", 22, false}, {"0:0:0:0:0:0:0:1", 22, false}, {"127.0.0.1", 0, false}, {"127.0.0.1", 65536, false}, {" 127.0.0.1", 22, false},
	} {
		got, ok := ExactHostKeyTarget(tc.host, tc.port)
		if ok != tc.ok || ok && (got.Addr() != netip.MustParseAddr(tc.host) || int(got.Port()) != tc.port) {
			t.Errorf("%q:%d -> %v, %v", tc.host, tc.port, got, ok)
		}
	}
}

func TestRecordedFactsSanitizeAndBound(t *testing.T) {
	for _, tc := range []struct{ field, raw, want string }{
		{"os_id", "de\x1b[31mbian\x1b[0m", "debian"}, {"os_id", "rocky", "rocky"},
		{"os_id", "ubuntu\u202e", "ubuntu"}, {"os_id", "unknown-free-text", ""}, {"os_id", "token123", ""}, {"os_id", strings.Repeat("\x00", 506) + "debian", "debian"}, {"os_id", strings.Repeat("\x00", 507) + "debian", ""},
		{"os_version", "12.5\n", "12.5"}, {"os_version", "22.04.3", "22.04.3"}, {"os_version", "secret material", ""}, {"os_version", "1.2.3.4.5", ""},
		{"kernel", "6.1.0-18-amd64\x1b]0;title\x07", "6.1.0-18-amd64"}, {"kernel", "6.8.1-100.fc40.x86_64", "6.8.1-100.fc40.x86_64"}, {"kernel", "6.1.0\nfree text", ""}, {"kernel", "6." + strings.Repeat("x", 700), ""}, {"kernel", "6.1-" + strings.Repeat("a.", 32) + "b", ""}, {"kernel", "6.1" + strings.Repeat("-"+strings.Repeat("a", 16), 3) + "-" + strings.Repeat("b", 9), "6.1" + strings.Repeat("-"+strings.Repeat("a", 16), 3) + "-" + strings.Repeat("b", 9)}, {"kernel", "6.1" + strings.Repeat("-"+strings.Repeat("a", 16), 3) + "-" + strings.Repeat("b", 10), ""},
		{"arch", "x86_64", "x86_64"}, {"arch", "aarch64\t", "aarch64"}, {"arch", "strange", ""}, {"other", "12", ""},
	} {
		if got := RecordedFact(tc.field, tc.raw); got != tc.want {
			t.Errorf("%s: got %q; want %q", tc.field, got, tc.want)
		}
	}
}

func TestEndpointRevisionIsCanonicalOpaqueDigest(t *testing.T) {
	for _, tc := range []struct {
		value string
		ok    bool
	}{
		{strings.Repeat("a", 64), true}, {strings.Repeat("0", 64), true}, {strings.Repeat("A", 64), false},
		{strings.Repeat("g", 64), false}, {strings.Repeat("a", 63), false}, {strings.Repeat("a", 65), false},
		{strings.Repeat("a", 63) + "\n", false}, {"", false},
	} {
		if EndpointRevision(tc.value) != tc.ok {
			t.Fatal("revision validation")
		}
	}
}
