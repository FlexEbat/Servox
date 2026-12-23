package config

import (
	"log/slog"
	"strings"
	"testing"
)

func TestOperationalConfigurationVariants(t *testing.T) {
	for stage, want := range map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError} {
		c, e := Load(func(k string) string {
			if k == "SERVOX_LOG_LEVEL" {
				return stage
			}
			return ""
		})
		if e != nil || c.LogLevel != want {
			t.Fatal(stage, c.LogLevel, e)
		}
	}
	for _, env := range []map[string]string{
		{"SERVOX_LOG_FORMAT": "xml"}, {"SERVOX_LOG_LEVEL": "verbose"}, {"SERVOX_JOBS_MAX_PARALLEL": "0"},
		{"SERVOX_LISTEN": "192.0.2.1:8080", "SERVOX_TLS_CERT": "a", "SERVOX_TLS_KEY": "b"},
		{"SERVOX_LISTEN": "broken without port"}, {"SERVOX_TRUSTED_PROXIES": "bad cidr"},
		{"SERVOX_BASE_URL": "https://bad_.example"}, {"SERVOX_BASE_URL": "https://[::1]:/"},
	} {
		if _, e := Load(func(k string) string { return env[k] }); e == nil {
			t.Errorf("accepted unsupported configuration: %v", env)
		}
	}
	if s, ok := CanonicalOrigin("http://[::1]:8080"); !ok || !strings.HasSuffix(s, ":8080") {
		t.Fatal(s, ok)
	}
}
