package store

import (
	"database/sql"
	"database/sql/driver"
	"testing"
	"time"
)

func TestS0A_5Mappers(t *testing.T) {
	s := newStore(t)
	var b DBBool
	if e := s.main.QueryRow("SELECT 1").Scan(&b); e != nil || !b {
		t.Fatal(b, e)
	}
	if e := s.main.QueryRow("SELECT 0").Scan(&b); e != nil || b {
		t.Fatal(b, e)
	}
	for _, arg := range []any{int64(2), nil, "true"} {
		if e := b.Scan(arg); e == nil {
			t.Errorf("accepted %v", arg)
		}
	}
	for _, wire := range []string{"2026-12-19T10:00:00Z", "2024-03-31T02:25:19.123456789+02:00"} {
		var u UTC
		v, _ := time.Parse(time.RFC3339Nano, wire)
		if e := s.main.QueryRow("SELECT ?", wire).Scan(&u); e != nil || !u.Equal(v) || u.Location() != time.UTC {
			t.Fatal(u, e)
		}
		value, e := u.Value()
		if e != nil || value != v.UTC().Format(time.RFC3339Nano) {
			t.Fatal(value, e)
		}
	}
	var u UTC
	if e := u.Scan(69); e == nil {
		t.Fatal("numeric timestamp accepted")
	}
	if e := u.Scan("invalid"); e == nil {
		t.Fatal("invalid timestamp accepted")
	}
}

type enumCodec interface {
	sql.Scanner
	driver.Valuer
}

func TestS0A_5EnumContracts(t *testing.T) {
	for _, c := range []struct {
		v      enumCodec
		values []string
	}{{new(Role), []string{"admin", "operator", "viewer"}},
		{new(Locale), []string{"ru", "en"}},
		{new(Theme), []string{"system", "light", "dark"}},
		{new(ServerStatus), []string{"provisioning", "online", "offline", "unknown", "error", "host_key_mismatch", "auth_failed"}},
		{new(PrivilegeMode), []string{"sudo", "root", "none"}},
		{new(JobKind), []string{"script", "builtin_op", "docker_op", "ansible"}},
		{new(JobStatus), []string{"pending", "running", "waiting_canary", "succeeded", "failed", "partial", "cancelled", "expired", "dry_run"}},
		{new(RunStatus), []string{"queued", "running", "succeeded", "failed", "skipped", "cancelled", "unknown", "expired", "rolled_back"}},
		{new(Severity), []string{"info", "warning", "critical"}},
		{new(AlertState), []string{"firing", "resolved"}},
		{new(ChannelKind), []string{"telegram", "matrix", "email", "webhook"}},
	} {
		for _, val := range c.values {
			if e := c.v.Scan([]byte(val)); e != nil {
				t.Fatal(e)
			}
			got, e := c.v.Value()
			if e != nil || got != val {
				t.Fatal(got, e)
			}
		}
		prev, _ := c.v.Value()
		if e := c.v.Scan("not-a-member"); e == nil {
			t.Fatalf("%T accepted unknown enum", c.v)
		}
		after, _ := c.v.Value()
		if prev != after {
			t.Fatal("failed scan changed destination")
		}
		if e := c.v.Scan(nil); e == nil {
			t.Error("accepted null enum")
		}
	}
}
