package config

import (
	"strings"
	"testing"
)

func TestConfigurationAddressAndNumericBounds(t *testing.T) {
	for _, s := range []string{"", strings.Repeat("a", 254), "a..b", strings.Repeat("a", 64) + ".org", "a-.org", "-a.org", "á.test"} {
		if validHost(s) {
			t.Errorf("validHost(%q) accepted", s)
		}
	}
	for _, s := range []string{"10-a.org", "A0.test.", "::1"} {
		if !validHost(s) {
			t.Error(s)
		}
	}
	for _, s := range []string{"", "001a", "+1", "0", "65536", "999999999999999999999"} {
		if _, ok := decimal(s, 65535); ok {
			t.Errorf("accepted decimal %q", s)
		}
	}
	for _, s := range []string{"https://a.test?q=1", "https://[example]", "https://[fe80::1%25local]", "https://a.test:65536", "https://user@a.test", "https://a.test/path", "ftp://test", "https://a.test:", "https://[127.0.0.1]"} {
		if _, ok := CanonicalOrigin(s); ok {
			t.Errorf("accepted origin %q", s)
		}
	}
	for _, p := range []struct{ k, v string }{{"SERVOX_BEHIND_PROXY", "bad"}, {"SERVOX_ALLOW_INSECURE_HTTP", "bad"}, {"SERVOX_OUTBOUND_ALLOW_PRIVATE", "bad"}, {"SERVOX_SERVICE_USER", "-invalid"}, {"SERVOX_ANSIBLE_SANDBOX", "unknown"}} {
		_, e := Load(func(k string) string {
			if k == p.k {
				return p.v
			}
			return ""
		})
		if e == nil {
			t.Errorf("accepted %s=%s", p.k, p.v)
		}
	}
}
