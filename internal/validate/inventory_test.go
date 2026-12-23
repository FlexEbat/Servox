package validate

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestS4_1ServerMetadataBoundsAndNormalization(t *testing.T) {
	for raw, want := range map[string]string{
		"Example.COM.": "example.com", " 192.0.2.8 ": "192.0.2.8", "::1": "::1", "[2001:0db8::8]": "2001:db8::8", "Bu\u0308cher.example": "bücher.example", "db-01": "db-01",
		strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61): strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61),
	} {
		s, c := Host(raw)
		if c != "" || s != want {
			t.Fatalf("host %q: %q, %v", raw, s, c)
		}
	}
	for _, raw := range []string{"", "exa\u034fmple.invalid", "exa\ufe0fmple.invalid", "exa\u200bmple.invalid", "exa\u00admple.invalid", "[db.invalid]", "[192.0.2.9]", "[missing", "fe80::1%lo", "https://example.invalid", "db.invalid:22", "[::1]:22", "a b", "a/b", "a@b.invalid", "bad..invalid", "bad_.invalid", "a?.invalid", "bad%25.invalid", "0.1.2.999", strings.Repeat("a", 254), strings.Repeat("a", 64) + ".invalid", "-a.invalid", "a-.invalid", "."} {
		if _, c := Host(raw); c == "" {
			t.Fatalf("invalid address %q accepted", raw)
		}
	}
	for _, k := range []struct {
		raw, want string
		ok        bool
	}{{"edge_01", "edge_01", true}, {"a", "a", true}, {"prod-a", "prod-a", true}, {strings.Repeat("a", 32), strings.Repeat("a", 32), true}, {"", "", false}, {"UP", "", false}, {"_tag", "", false}, {"a.b", "", false}, {strings.Repeat("a", 33), "", false}} {
		s, c := Tag(k.raw)
		if (c == "") != k.ok || (k.ok && s != k.want) {
			t.Fatalf("tag %q", k.raw)
		}
	}
	if !Country("") || !Country("NL") || !Country("AQ") || Country("ZZ") || Country("nl") || Country("A") || Country("USA") {
		t.Fatal("country boundary")
	}
	base := ServerInput{Name: " Cafe\u0301 ", Host: "db.invalid", Port: 22, Country: "NL", Description: "  note\nnext\tline  ", Tags: []string{"z", "a", "a"}}
	got, c := Server(base)
	if c != "" || got.Name != "Café" || got.Description != base.Description || !slices.Equal(got.Tags, []string{"a", "z"}) {
		t.Fatal("metadata not normalized", c)
	}
	for _, change := range []struct {
		edit func(*ServerInput)
		code Code
	}{
		{func(s *ServerInput) { s.Name = "" }, "name_required"}, {func(s *ServerInput) { s.Name = strings.Repeat("x", 65) }, "name_too_long"}, {func(s *ServerInput) { s.Name = "line\nname" }, "name_invalid"}, {func(s *ServerInput) { s.Name = "safe\u202ename" }, "name_invalid"}, {func(s *ServerInput) { s.Host = "bad/path" }, "host_invalid"}, {func(s *ServerInput) { s.Port = 0 }, "port_out_of_range"}, {func(s *ServerInput) { s.Port = 65536 }, "port_out_of_range"}, {func(s *ServerInput) { s.Country = "XX" }, "country_invalid"}, {func(s *ServerInput) { s.Description = strings.Repeat("x", 501) }, "description_too_long"}, {func(s *ServerInput) { s.Description = "bad\x1b[0m" }, "description_invalid"}, {func(s *ServerInput) { s.Description = "bad\u202e" }, "description_invalid"}, {func(s *ServerInput) { s.Tags = []string{"BAD"} }, "tag_invalid"}, {func(s *ServerInput) { s.Tags = make([]string, 21) }, "tags_out_of_range"},
	} {
		v := base
		change.edit(&v)
		if _, c := Server(v); c != change.code {
			t.Fatalf("validation code %q, want %q", c, change.code)
		}
	}
	for _, p := range []int{1, 65535} {
		v := base
		v.Name = strings.Repeat("a", 64)
		v.Port = p
		v.Description = strings.Repeat("x", 500)
		v.Tags = nil
		for i := range 20 {
			v.Tags = append(v.Tags, fmt.Sprintf("tag%d", i))
		}
		if _, c := Server(v); c != "" {
			t.Fatal(c)
		}
	}
	if got := SafeDisplay("a\x1b[31mred\x1b[0m\x1b]0;title\x07b\u009b2Kc\u202e\x00\n\t"); got != "aredbc\n\t" {
		t.Fatalf("display control filtering: %q", got)
	}
}
func TestS4_11MaintenanceWindowBoundaries(t *testing.T) {
	now := time.Date(2030, 5, 1, 6, 0, 0, 0, time.UTC)
	if v, c := Maintenance(nil, now); v != "" || c != "" {
		t.Fatal("clear")
	}
	for _, d := range []time.Duration{time.Nanosecond, 30 * 24 * time.Hour} {
		raw := now.Add(d).In(time.FixedZone("demo", -5*60*60)).Format(time.RFC3339Nano)
		v, c := Maintenance(&raw, now)
		if c != "" || v != now.Add(d).Format(time.RFC3339Nano) {
			t.Fatal(v, c)
		}
	}
	for _, raw := range []string{"", "yesterday", now.Add(-time.Nanosecond).Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), now.Add(30*24*time.Hour + time.Nanosecond).Format(time.RFC3339Nano)} {
		if _, c := Maintenance(&raw, now); c == "" {
			t.Fatal("invalid deadline accepted")
		}
	}
}

func TestS4_1SectionFields(t *testing.T) {
	for _, p := range []int{0, 1_000_000} {
		g, c := Group(GroupInput{Name: " Cafe\u0301 ", Position: p})
		if c != "" || g.Name != "Café" || g.Position != p {
			t.Fatal(g, c)
		}
	}
	for _, p := range []int{-1, 1_000_001} {
		if _, c := Group(GroupInput{Name: "x", Position: p}); c != "position_out_of_range" {
			t.Fatal(c)
		}
	}
	if _, c := Group(GroupInput{Name: "x\u202ey"}); c != "name_invalid" {
		t.Fatal(c)
	}
}
