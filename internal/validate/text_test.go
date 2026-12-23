package validate

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestS0A_7GeneralTextRules(t *testing.T) {
	for _, c := range []struct {
		name  string
		input any
		rule  TextRule
		value string
		err   Code
	}{
		{"required type", 42, TextRule{Field: "title", Max: 4, Required: true}, "", "title_required"},
		{"optional type", []byte("x"), TextRule{Field: "title", Max: 4}, "", ""},
		{"blank name", "  \t ", TextRule{Field: "name", Max: 5, Required: true, Name: true}, "", "name_required"},
		{"NFC before length", " e\u0301 ", TextRule{Field: "name", Max: 1, Name: true}, "é", ""},
		{"rune length", "🙂é", TextRule{Field: "title", Max: 2}, "🙂é", ""},
		{"bytes after normalizing", "a\r\n", TextRule{Field: "body", Max: 2, Bytes: true, Script: true}, "a\n", ""},
		{"byte maximum", "🙂", TextRule{Field: "body", Max: 3, Bytes: true, Script: true}, "", "body_too_long"},
		{"free whitespace", " a\r\nb\rc ", TextRule{Field: "text", Max: 7}, " a\nb\nc ", ""},
		{"unsafe control", "a\x7f", TextRule{Field: "name", Max: 8, Name: true}, "", "name_invalid"},
		{"hidden control", "\vAB", TextRule{Field: "name", Max: 8, Name: true}, "", "name_invalid"},
		{"script preserves escape", "\x1bcode", TextRule{Field: "body", Max: 10, Script: true}, "\x1bcode", ""},
		{"script forbids NUL", "a\x00", TextRule{Field: "body", Max: 8, Script: true}, "", "body_invalid"},
		{"length first", "a\x00b", TextRule{Field: "name", Max: 2, Name: true}, "", "name_too_long"},
		{"invalid utf8", string([]byte{0xff}), TextRule{Field: "text", Max: 4}, "", "text_invalid"},
	} {
		t.Run(c.name, func(t *testing.T) {
			v, e := Text(c.input, c.rule)
			if e != c.err || v != c.value {
				t.Fatalf("got %q,%q; want %q,%q", v, e, c.value, c.err)
			}
		})
	}
}
func FuzzS0A_7Text(f *testing.F) {
	for _, s := range []string{"", "  A", "A\r\nB", "e\u0301", "\x00", strings.Repeat("x", 9)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, c := Text(s, TextRule{Field: "name", Max: 8, Required: true, Name: true})
		if c == "" && (v == "" || strings.TrimSpace(v) != v || strings.Contains(v, "\r") || utf8.RuneCountInString(v) > 8) {
			t.Fatalf("invalid successful normalization: %q", v)
		}
	})
}
