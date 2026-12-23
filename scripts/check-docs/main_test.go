package main

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
)

const src = "# Правила\n**Версия: v2** (2026-12-22)\n**Локализация: включена**\n## Один\n### Два\n~~~text\n# not a heading\n~~~\n"
const eng = "# Specification\n**Version: v2** (2026-12-22)\n**Localization: enabled**\n## One\n### Two\n~~~text\n# not a heading\n~~~\n"

func translated(s, v string) map[string]string {
	return map[string]string{"ru": "<!-- i18n-source: tech.en.md sha256:" + SourceHash(s) + " -->\n" + v}
}
func TestS0B_2Documents(t *testing.T) {
	deferred := strings.Replace(src, "включена", "отложена", 1)
	type item struct {
		name, source string
		tr           map[string]string
		ok           bool
	}
	for _, tc := range []item{
		{"deferred", deferred, nil, true}, {"enabled", src, translated(src, eng), true}, {"bad mode", strings.Replace(src, "включена", "other", 1), nil, false}, {"required source header", "# text\n", nil, false}, {"marker curly", deferred + "text {{name}}", nil, false}, {"marker comment", deferred + "<!-- TEMPLATE: fill -->", nil, false}, {"marker quote", deferred + "> ШАБЛОН: заполнить", nil, false}, {"missing translation", src, nil, false}, {"empty header", src, map[string]string{"ru": eng}, false}, {"old hash", src, translated(src+" ", eng), false}, {"heading count", src, translated(src, eng+"\n## Another"), false}, {"heading order", src, translated(src, strings.Replace(eng, "## One\n### Two", "### One\n## Two", 1)), false}, {"code count", src, translated(src, eng+"\n~~~\nline\n~~~"), false}, {"version", src, translated(src, strings.Replace(eng, "v2", "v1", 1)), false}, {"mirror mode", src, translated(src, strings.Replace(eng, "enabled", "deferred", 1)), false}, {"unclosed fence", deferred + "~~~\n", nil, false}, {"duplicate version", strings.Replace(src, "## Один", "Version: v2\n## Один", 1), nil, false}, {"duplicate mode", strings.Replace(src, "## Один", "Localization: enabled\n## Один", 1), nil, false}, {"mirror marker", src, translated(src, eng+"\n[TEMPLATE]"), false}, {"broken mirror", src, translated(src, eng+"~~~"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if e := Validate(tc.source, tc.tr); (e == nil) != tc.ok {
				t.Fatalf("expected ok=%t: %v", tc.ok, e)
			}
		})
	}
}
func TestS0B_2NormalizedSourceHash(t *testing.T) {
	s := "a\nb\n"
	sum := sha256.Sum256([]byte(s))
	want := fmt.Sprintf("%x", sum[:6])
	if SourceHash("a\r\nb\r\n") != want {
		t.Fatal("CRLF source hash must equal the LF digest")
	}
	if SourceHash("a\rb") == SourceHash("a\nb") {
		t.Fatal("standalone carriage return is not CRLF")
	}
}
func TestS0B_2DocumentTree(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files fstest.MapFS
		ok    bool
	}{
		{"missing source", fstest.MapFS{"tech.ru.md": {Data: []byte(eng)}}, false}, {"deferred", fstest.MapFS{"tech.en.md": {Data: []byte(strings.Replace(src, "включена", "отложена", 1))}}, true}, {"missing mirror", fstest.MapFS{"tech.en.md": {Data: []byte(src)}}, false}, {"pair", fstest.MapFS{"tech.en.md": {Data: []byte(src)}, "tech.ru.md": {Data: []byte(translated(src, eng)["ru"])}}, true}, {"bad mode", fstest.MapFS{"tech.en.md": {Data: []byte("x")}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if e := checkTree(tc.files); (e == nil) != tc.ok {
				t.Fatal(e)
			}
		})
	}
}

func TestS0B_2ShortFenceAndPunctuation(t *testing.T) {
	for _, line := range []string{"`xx", "~~text", "a```", " ~ text", ""} {
		if mark, n := fence(line); mark != 0 || n != 0 {
			t.Errorf("%q: %v,%v", line, mark, n)
		}
	}
	for _, line := range []string{"TEMPLATE", "[TEMPLATE] trailing", "<!-- template -->", " > template: fill"} {
		if !hasMarker(line) {
			t.Errorf("missed %q", line)
		}
	}
	if hasMarker("Document template examples.\nTemplate matching is supported.") {
		t.Fatal("normal prose is not a template marker")
	}
}

func TestS0B_2OwnerApprovedEnglishOriginal(t *testing.T) {
	files := fstest.MapFS{"tech.en.md": {Data: []byte(eng)}, "tech.ru.md": {Data: []byte(translated(eng, src)["ru"])}, "tech.md": {Data: []byte("historical path must not override the approved original")}}
	if e := checkTree(files); e != nil {
		t.Fatal(e)
	}
	delete(files, "tech.en.md")
	if e := checkTree(files); e == nil {
		t.Fatal("unapproved fallback accepted")
	}
}
