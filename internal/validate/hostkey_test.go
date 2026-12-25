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

func TestHostFingerprintAndType(t *testing.T) {
	valid := "SHA256:" + strings.Repeat("A", 43)
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{valid, true}, {"SHA256:" + strings.Repeat("A", 42) + "B", false}, {"SHA256:" + strings.Repeat("?", 43), false}, {valid + "=", false}, {"sha256:" + strings.Repeat("A", 43), false}, {"", false}, {"SHA256:A", false},
	} {
		if HostFingerprint(tc.value) != tc.want {
			t.Error("wrong public fingerprint validation")
		}
	}
	for _, v := range []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"} {
		if !HostKeyType(v) {
			t.Fatal("supported type rejected")
		}
	}
	if HostKeyType("ssh-dss") || HostKeyType("") {
		t.Fatal("unsupported type admitted")
	}
}

func TestHostKeyDNSNameExact(t *testing.T) {
	for _, v := range []string{"fixture.example", "test-1.private", "xn--bcher-kva.example"} {
		if !HostKeyDNSName(v) {
			t.Fatal("canonical name refused")
		}
	}
	for _, v := range []string{"", "localhost", "Fixture.example", "x.example.", "*.example", "x/y.example", "x.1", "127.0.0.1", "a\\.b", "a.é", "-a.example", "a..example", strings.Repeat("x", 254) + ".a"} {
		if HostKeyDNSName(v) {
			t.Fatal("ambiguous or invalid name admitted", v)
		}
	}
}

func TestRecordedFactsClosedObservation(t *testing.T) {
	good := HostFacts{OSID: "debian", OSVersion: "12", Kernel: "6.1.0-42-amd64", Arch: "x86_64"}
	if !good.Valid() {
		t.Fatal("valid structured facts refused")
	}
	for _, bad := range []HostFacts{{"", good.OSVersion, good.Kernel, good.Arch}, {"de\x1bbian", good.OSVersion, good.Kernel, good.Arch}, {good.OSID, "", good.Kernel, good.Arch}, {good.OSID, "12\n", good.Kernel, good.Arch}, {good.OSID, good.OSVersion, "", good.Arch}, {good.OSID, good.OSVersion, "6.1.0\x00", good.Arch}, {good.OSID, good.OSVersion, good.Kernel, ""}, {good.OSID, good.OSVersion, good.Kernel, "x86_64\u202e"}} {
		if bad.Valid() {
			t.Fatal("invalid or normalized observation accepted")
		}
	}
}

func TestServiceProofDedicatedAccount(t *testing.T) {
	for _, tc := range []struct {
		name string
		ok   bool
	}{
		{"servox", true}, {"a", true}, {"_", true}, {"a-z_9", true}, {strings.Repeat("a", 32), true},
		{"root", false}, {"", false}, {"0", false}, {"-admin", false}, {"a b", false}, {"USER", false}, {"fixture@example", false}, {"a\n", false}, {strings.Repeat("a", 33), false},
	} {
		if ServiceProofUser(tc.name) != tc.ok {
			t.Fatal("unexpected dedicated service account validation", tc.name)
		}
	}
}
