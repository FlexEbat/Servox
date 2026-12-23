package config

import (
	"strings"
	"testing"
)

func TestS0A_3RejectsConfigBeforeStartup(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		bad  string
	}{
		{"defaults", nil, ""}, {"sandbox", map[string]string{"SERVOX_ANSIBLE_SANDBOX": "unknown"}, "SERVOX_ANSIBLE_SANDBOX"}, {"private", map[string]string{"SERVOX_OUTBOUND_ALLOW_PRIVATE": "yes"}, "SERVOX_OUTBOUND_ALLOW_PRIVATE"}, {"service", map[string]string{"SERVOX_SERVICE_USER": "bad user"}, "SERVOX_SERVICE_USER"}, {"ipv6", map[string]string{"SERVOX_LISTEN": "[::1]:8081"}, ""},
		{"ipv4-mapped-loopback", map[string]string{"SERVOX_LISTEN": "[::ffff:127.0.0.2]:8081"}, ""},
		{"empty-host-is-public", map[string]string{"SERVOX_LISTEN": ":8080"}, "SERVOX_LISTEN"},
		{"public-plain", map[string]string{"SERVOX_LISTEN": "0.0.0.0:8080", "SERVOX_BASE_URL": "http://panel.test"}, "SERVOX_LISTEN"},
		{"named-host-not-loopback", map[string]string{"SERVOX_LISTEN": "localhost.evil:8080"}, "SERVOX_LISTEN"},
		{"base-needed", map[string]string{"SERVOX_LISTEN": "0.0.0.0:8080", "SERVOX_ALLOW_INSECURE_HTTP": "1"}, "SERVOX_BASE_URL"},
		{"public-explicit", map[string]string{"SERVOX_LISTEN": ":8080", "SERVOX_BASE_URL": "http://panel.test", "SERVOX_ALLOW_INSECURE_HTTP": "1"}, ""},
		{"tls-pair", map[string]string{"SERVOX_TLS_KEY": "/tmp/key"}, "SERVOX_TLS_CERT"},
		{"proxy", map[string]string{"SERVOX_LISTEN": ":8080", "SERVOX_BEHIND_PROXY": "1", "SERVOX_BASE_URL": "https://panel.test", "SERVOX_TRUSTED_PROXIES": "127.0.0.0/8, ::1/128"}, ""},
		{"bad-cidr", map[string]string{"SERVOX_TRUSTED_PROXIES": "not-a-network"}, "SERVOX_TRUSTED_PROXIES"},
		{"bool", map[string]string{"SERVOX_BEHIND_PROXY": "true"}, "SERVOX_BEHIND_PROXY"},
		{"insecure-bool", map[string]string{"SERVOX_ALLOW_INSECURE_HTTP": "yes"}, "SERVOX_ALLOW_INSECURE_HTTP"},
		{"port-zero", map[string]string{"SERVOX_LISTEN": "127.0.0.1:0"}, "SERVOX_LISTEN"},
		{"port-max", map[string]string{"SERVOX_LISTEN": "localhost:65536"}, "SERVOX_LISTEN"},
		{"bad-address", map[string]string{"SERVOX_LISTEN": "bad address:8080"}, "SERVOX_LISTEN"},
		{"bad-body", map[string]string{"SERVOX_MAX_BODY_BYTES": "0"}, "SERVOX_MAX_BODY_BYTES"},
		{"jobs-cap", map[string]string{"SERVOX_JOBS_MAX_PARALLEL": "51"}, "SERVOX_JOBS_MAX_PARALLEL"},
		{"url-userinfo", map[string]string{"SERVOX_BASE_URL": "http://x@local.test"}, "SERVOX_BASE_URL"},
		{"url-emptyport", map[string]string{"SERVOX_BASE_URL": "http://local.test:"}, "SERVOX_BASE_URL"},
		{"relative-directory", map[string]string{"SERVOX_DATA_DIR": "test"}, "SERVOX_DATA_DIR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, e := Load(func(k string) string { return tc.env[k] })
			if tc.bad == "" {
				if e != nil {
					t.Fatal(e)
				}
				if cfg.MaxBodyBytes != 1048576 || cfg.JobsMaxParallel != 50 {
					t.Fatalf("incorrect defaults: %+v", cfg)
				}
				return
			}
			if e == nil || !strings.Contains(e.Error(), tc.bad) {
				t.Fatalf("error %v does not identify %s", e, tc.bad)
			}
		})
	}
}

func TestS0A_3CanonicalBaseURL(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"https://Panel.Example:443/", "https://panel.example"}, {"http://panel.example:80", "http://panel.example"}, {"https://[2001:0db8:0:0:0:0:0:1]:443", "https://[2001:db8::1]"}, {"https://[::1]:8443/", "https://[::1]:8443"},
	} {
		t.Run("BUG-1 "+tc.raw, func(t *testing.T) {
			cfg, e := Load(func(k string) string {
				if k == "SERVOX_BASE_URL" {
					return tc.raw
				}
				return ""
			})
			if e != nil || cfg.BaseURL != tc.want {
				t.Fatalf("got %q, %v; want %q", cfg.BaseURL, e, tc.want)
			}
		})
	}
}
