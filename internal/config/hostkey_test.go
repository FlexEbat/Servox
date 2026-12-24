package config

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestHostKeyAllowlistDefaultDeny(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want []netip.AddrPort
		bad  bool
	}{
		{"", nil, false}, {"127.0.0.1:2222", []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:2222")}, false},
		{"10.2.3.4:22, [::1]:2200", []netip.AddrPort{netip.MustParseAddrPort("10.2.3.4:22"), netip.MustParseAddrPort("[::1]:2200")}, false},
		{"localhost:22", nil, true}, {"10.2.3.0/24", nil, true}, {"0.0.0.0:22", nil, true}, {"169.254.169.254:22", nil, true},
		{"[::ffff:127.0.0.1]:22", nil, true}, {"[fe80::1%lo]:22", nil, true}, {"5.5.5.5:22", nil, true},
		{"127.0.0.1:0", nil, true}, {"127.0.0.1:65536", nil, true}, {"127.0.0.1:022", nil, true},
		{"127.0.0.1:22,", nil, true}, {"127.0.0.1:22,127.0.0.1:22", nil, true}, {"[0:0:0:0:0:0:0:1]:22", nil, true},
	} {
		c, e := Load(func(k string) string {
			if k == "SERVOX_HOSTKEY_TARGETS" {
				return tc.raw
			}
			return ""
		})
		if tc.bad {
			if e == nil || !strings.Contains(e.Error(), "SERVOX_HOSTKEY_TARGETS") {
				t.Fatal("invalid allowlist", tc.raw)
			}
			continue
		}
		if e != nil || fmt.Sprint(c.HostKeyTargets) != fmt.Sprint(tc.want) {
			t.Fatalf("allowlist got %v, %v", c.HostKeyTargets, e)
		}
	}
	var raw []string
	for i := 1; i <= 17; i++ {
		raw = append(raw, fmt.Sprintf("127.0.0.1:%d", i))
	}
	if c, e := Load(func(k string) string {
		if k == "SERVOX_HOSTKEY_TARGETS" {
			return strings.Join(raw[:16], ",")
		}
		return ""
	}); e != nil || len(c.HostKeyTargets) != 16 {
		t.Fatal("valid limit rejected")
	}
	if _, err := Load(func(k string) string {
		if k == "SERVOX_HOSTKEY_TARGETS" {
			return strings.Join(raw, ",")
		}
		return ""
	}); err == nil {
		t.Fatal("unbounded target list")
	}
}
