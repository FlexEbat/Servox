package config

import (
	"strings"
	"testing"
)

func TestServiceProofRequiresExplicitExactSubsetAndDedicatedAccount(t *testing.T) {
	for _, tc := range []struct {
		targets, user string
		n             int
		ok            bool
	}{
		{"", "root", 0, true},
		{"127.0.0.1:2222", "", 1, true},
		{"127.0.0.1:2222,[::1]:2200", "fixture", 2, true},
		{"127.0.0.1:2222", "root", 0, false},
		{"127.0.0.1:2222", "0", 0, false},
		{"127.0.0.1:2222", "user@example", 0, false},
		{"127.0.0.1:2223", "fixture", 0, false},
		{"localhost:2222", "fixture", 0, false},
		{strings.Repeat("127.0.0.1:2222,", 17), "fixture", 0, false},
		{"127.0.0.1:2222,127.0.0.1:2222", "fixture", 0, false},
	} {
		c, e := Load(func(key string) string {
			switch key {
			case "SERVOX_HOSTKEY_TARGETS":
				return "127.0.0.1:2222,[::1]:2200"
			case "SERVOX_SERVICE_VERIFY_TARGETS":
				return tc.targets
			case "SERVOX_SERVICE_USER":
				return tc.user
			}
			return ""
		})
		if (e == nil) != tc.ok || len(c.ServiceProofTargets) != tc.n {
			t.Fatal("wrong service-proof capability configuration", tc.targets, tc.user)
		}
	}
}
