package config

import (
	"strings"
	"testing"
)

func TestTLSRequiresTheSecurePublicOrigin(t *testing.T) {
	for _, env := range []map[string]string{{"SERVOX_TLS_CERT": "a", "SERVOX_TLS_KEY": "b", "SERVOX_BASE_URL": "http://panel.test"}, {"SERVOX_BEHIND_PROXY": "1", "SERVOX_BASE_URL": "http://panel.test"}} {
		if _, e := Load(func(k string) string { return env[k] }); e == nil || !strings.Contains(e.Error(), "HTTPS") {
			t.Fatalf("expected HTTPS requirement, got %v", e)
		}
	}
	if _, ok := CanonicalOrigin("http://2001:db8::1:80"); ok {
		t.Fatal("accepted an unbracketed IPv6 authority")
	}
}
