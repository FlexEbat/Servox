// Package i18n contains the default-language catalog. No request sets a global language.
package i18n

import (
	"regexp"
	"strings"
)

const Default = "ru"

var placeholder = regexp.MustCompile(`\{([A-Za-z][A-Za-z0-9_]*)\}`)

func T(locale, key string, values map[string]string) string {
	// Other catalogs become selectable in slice L. Fallback is per call.
	catalog := map[string]map[string]string{Default: ru}[locale]
	if catalog == nil {
		catalog = ru
	}
	s, ok := catalog[key]
	if !ok {
		return key
	}
	return placeholder.ReplaceAllStringFunc(s, func(token string) string {
		if value, ok := values[token[1:len(token)-1]]; ok {
			return value
		}
		return token
	})
}
func Error(locale, code, field string) string {
	key := "error." + code
	if _, ok := ru[key]; ok {
		return T(locale, key, nil)
	}
	for _, ending := range []string{"_required", "_too_long", "_invalid", "_out_of_range"} {
		if strings.HasSuffix(code, ending) {
			if field == "" {
				field = strings.TrimSuffix(code, ending)
			}
			return T(locale, "error.field"+ending, map[string]string{"field": field})
		}
	}
	return key
}
