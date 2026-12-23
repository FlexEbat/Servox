package main

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"servox/internal/i18n"
	"strings"
)

func normalized(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }
func SourceHash(source string) string {
	h := sha256.Sum256([]byte(normalized(source)))
	return fmt.Sprintf("%x", h[:6])
}

type doc struct {
	mode, version string
	headings      []int
	blocks        int
}

var heading = regexp.MustCompile(`^ {0,3}(#{1,6})[ \t]+\S`)

func fence(line string) (byte, int) {
	s := strings.TrimSpace(line)
	if len(s) < 3 || (s[0] != '`' && s[0] != '~') {
		return 0, 0
	}
	i := 1
	for i < len(s) && s[i] == s[0] {
		i++
	}
	if i < 3 {
		return 0, 0
	}
	return s[0], i
}
func field(s string) (string, string, bool) {
	s = strings.TrimSpace(strings.ReplaceAll(s, "**", ""))
	a, b, ok := strings.Cut(s, ":")
	return strings.ToLower(strings.TrimSpace(a)), strings.TrimSpace(b), ok
}
func parse(source string) (doc, error) {
	var d doc
	var delim byte
	size := 0
	header := true
	for _, line := range strings.Split(normalized(source), "\n") {
		mark, n := fence(line)
		if delim != 0 {
			if mark == delim && n >= size && strings.TrimSpace(strings.TrimSpace(line)[n:]) == "" {
				delim = 0
			}
			continue
		}
		if mark != 0 {
			delim, size = mark, n
			d.blocks++
			continue
		}
		if m := heading.FindStringSubmatch(line); m != nil {
			level := len(m[1])
			d.headings = append(d.headings, level)
			if level >= 2 {
				header = false
			}
		}
		if !header {
			continue
		}
		k, v, ok := field(line)
		if !ok {
			continue
		}
		switch k {
		case "localization", i18n.SpecRULocalization:
			if d.mode != "" {
				return d, fmt.Errorf("duplicate localization header")
			}
			switch strings.ToLower(v) {
			case "deferred", i18n.SpecRUDeferred:
				d.mode = "deferred"
			case "enabled", i18n.SpecRUEnabled:
				d.mode = "enabled"
			default:
				return d, fmt.Errorf("invalid localization mode %q", v)
			}
		case "version", i18n.SpecRUVersion:
			if d.version != "" {
				return d, fmt.Errorf("duplicate version header")
			}
			d.version = v
		}
	}
	if delim != 0 {
		return d, fmt.Errorf("unclosed fenced block")
	}
	if d.mode == "" || d.version == "" {
		return d, fmt.Errorf("missing localization or version in document header")
	}
	return d, nil
}
func hasMarker(s string) bool {
	if strings.Contains(s, "{{") {
		return true
	}
	for _, line := range strings.Split(normalized(s), "\n") {
		s := strings.TrimSpace(line)
		s = strings.TrimSpace(strings.TrimPrefix(s, ">"))
		s = strings.TrimSpace(strings.TrimPrefix(s, "<!--"))
		s = strings.Trim(strings.TrimSpace(s), "*[]")
		s = strings.ToLower(s)
		for _, key := range []string{"template", i18n.SpecRUTemplate} {
			if s == key || strings.HasPrefix(s, key+":") || strings.HasPrefix(s, key+"]") || strings.HasPrefix(s, key+" -->") {
				return true
			}
		}
	}
	return false
}
func Validate(source string, translations map[string]string) error {
	if hasMarker(source) {
		return fmt.Errorf("unfilled template marker in tech.en.md")
	}
	d, e := parse(source)
	if e != nil {
		return e
	}
	if d.mode == "deferred" {
		return nil
	}
	// The two contract languages are English (approved source) and Russian (future translation).
	mirror, ok := translations["ru"]
	if !ok {
		return fmt.Errorf("missing tech.ru.md")
	}
	if hasMarker(mirror) {
		return fmt.Errorf("unfilled template marker in tech.ru.md")
	}
	top, _, _ := strings.Cut(normalized(mirror), "\n")
	if top != "<!-- i18n-source: tech.en.md sha256:"+SourceHash(source)+" -->" {
		return fmt.Errorf("incorrect translation source name or hash")
	}
	m, e := parse(mirror)
	if e != nil {
		return e
	}
	if m.mode != d.mode || m.version != d.version {
		return fmt.Errorf("translation mode or version mismatch")
	}
	if len(d.headings) != len(m.headings) {
		return fmt.Errorf("heading count mismatch")
	}
	for i, h := range d.headings {
		if m.headings[i] != h {
			return fmt.Errorf("heading level mismatch at %d", i+1)
		}
	}
	if m.blocks != d.blocks {
		return fmt.Errorf("fenced block count mismatch")
	}
	return nil
}
