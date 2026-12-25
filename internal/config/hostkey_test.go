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

func TestHostKeyNamesExplicitMapping(t *testing.T) {
	for _, tc := range []struct {
		names, targets string
		ok             bool
	}{
		{"", "", true}, {"fixture.example:2222=127.0.0.1:2222", "127.0.0.1:2222", true}, {"fixture.example:2222=[::1]:2222", "[::1]:2222", true},
		{"fixture.example:2222=127.0.0.1:2222", "", false}, {"fixture.example:2222=127.0.0.1:2223", "127.0.0.1:2223", false}, {"Fixture.example:2222=127.0.0.1:2222", "127.0.0.1:2222", false}, {"[fixture.example]:2222=127.0.0.1:2222", "127.0.0.1:2222", false}, {"fixture.example.:2222=127.0.0.1:2222", "127.0.0.1:2222", false}, {"*.example:2222=127.0.0.1:2222", "127.0.0.1:2222", false}, {"fixture.example:02222=127.0.0.1:2222", "127.0.0.1:2222", false}, {"fixture.example:2222", "127.0.0.1:2222", false},
		{"fixture.example:2222=127.0.0.1:2222,fixture.example:2222=127.0.0.1:2222", "127.0.0.1:2222", false},
		{strings.Repeat("x.example:22=127.0.0.1:22,", 16) + "y.example:22=127.0.0.1:22", "127.0.0.1:22", false},
	} {
		c, e := Load(func(k string) string {
			switch k {
			case "SERVOX_HOSTKEY_NAMES":
				return tc.names
			case "SERVOX_HOSTKEY_TARGETS":
				return tc.targets
			}
			return ""
		})
		if (e == nil) != tc.ok {
			t.Fatal("wrong exact DNS mapping validation", e)
		}
		if tc.ok && tc.names != "" && len(c.HostKeyNames) != 1 {
			t.Fatal("mapping not preserved")
		}
	}
}

func TestRecordedFactsRequiresSeparateExactSubset(t *testing.T) {
	for _, tc := range []struct {
		hosts, facts string
		want         int
		ok           bool
	}{
		{"127.0.0.1:2222", "", 0, true}, {"127.0.0.1:2222,[::1]:2200", "127.0.0.1:2222,[::1]:2200", 2, true}, {"", "127.0.0.1:2222", 0, false}, {"127.0.0.1:2222", "127.0.0.1:2223", 0, false}, {"127.0.0.1:2222", "localhost:2222", 0, false}, {"127.0.0.1:2222", "127.0.0.1:2222,127.0.0.1:2222", 0, false}, {"127.0.0.1:2222", "127.0.0.1:02222", 0, false}, {"127.0.0.1:2222", "169.254.169.254:22", 0, false}, {"127.0.0.1:2222", strings.Repeat("127.0.0.1:2222,", 17), 0, false},
	} {
		c, e := Load(func(k string) string {
			switch k {
			case "SERVOX_HOSTKEY_TARGETS":
				return tc.hosts
			case "SERVOX_FACTS_TARGETS":
				return tc.facts
			}
			return ""
		})
		if (e == nil) != tc.ok || len(c.HostFactsTargets) != tc.want {
			t.Fatal("wrong explicit facts target subset")
		}
	}
}
