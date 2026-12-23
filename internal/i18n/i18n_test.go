package i18n

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestS0A_8CatalogAndPlaceholders(t *testing.T) {
	b, e := os.ReadFile("../../web/src/i18n/ru.ts")
	if e != nil {
		t.Fatal(e)
	}
	src := string(b)
	for k, v := range ru {
		if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
			t.Fatal(k)
		}
		re := regexp.MustCompile(`"` + regexp.QuoteMeta(k) + `"\s*:\s*"([^"]+)"`)
		m := re.FindStringSubmatch(src)
		if len(m) != 2 {
			t.Fatalf("missing client key %s", k)
		}
		if strings.Join(placeholder.FindAllString(v, -1), "/") != strings.Join(placeholder.FindAllString(m[1], -1), "/") {
			t.Fatalf("placeholder mismatch for %s", k)
		}
	}
	if s := Error("en", "name_required", "Имя"); s != "Заполните поле «Имя»" {
		t.Fatal(s)
	}
	if T("ru", "missing", nil) != "missing" {
		t.Fatal("missing key hidden")
	}
	for _, code := range []string{"invalid_json", "body_too_large", "forbidden", "not_found"} {
		if s := Error(Default, code, ""); s == "" || strings.HasPrefix(s, "error.") {
			t.Fatal(code, s)
		}
	}
}
