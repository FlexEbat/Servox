package validate

import (
	"golang.org/x/text/unicode/norm"
	"strings"
	"unicode"
	"unicode/utf8"
)

type Code string

// TextRule defines how one contract field is stored; names/addresses get NFC,
// whereas scripts and other free text preserve their surrounding whitespace.
type TextRule struct {
	Field                         string
	Max                           int
	Required, Name, Bytes, Script bool
}

func Text(raw any, rule TextRule) (string, Code) {
	s, _ := raw.(string)
	original := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(s)
	s = original
	if rule.Name {
		s = strings.TrimSpace(s)
	}
	if s == "" && rule.Required {
		return "", Code(rule.Field + "_required")
	}
	if rule.Name {
		s = norm.NFC.String(s)
	}
	n := utf8.RuneCountInString(s)
	if rule.Bytes {
		n = len(s)
	}
	if n > rule.Max {
		return "", Code(rule.Field + "_too_long")
	}
	if !utf8.ValidString(original) {
		return "", Code(rule.Field + "_invalid")
	}
	for _, r := range original {
		if r == 0 || (!rule.Script && r != '\n' && r != '\t' && unicode.IsControl(r)) {
			return "", Code(rule.Field + "_invalid")
		}
	}
	return s, ""
}
