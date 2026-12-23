package httpapi

import (
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// safeRedirect keeps navigation inside the application; the optional fallback is a trusted application path.
func safeRedirect(target any, fallbacks ...string) string {
	fallback := "/"
	if len(fallbacks) > 0 {
		fallback = fallbacks[0]
	}
	s, ok := target.(string)
	if !ok || s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > 2048 || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.ContainsRune(s, '\\') || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return fallback
	}
	u, e := url.Parse(s)
	if e != nil || u.Host != "" || u.IsAbs() {
		return fallback
	}
	// Preserve escaped separators: decoding them before returning could turn a
	// local path into a protocol-relative Location header.
	u.Fragment = ""
	u.RawFragment = ""
	resolved := (&url.URL{Scheme: "https", Host: "servox.invalid", Path: "/"}).ResolveReference(u)
	p := resolved.EscapedPath()
	if ambiguousRoot(u.EscapedPath()) || strings.HasPrefix(p, "//") {
		return fallback
	}
	if resolved.ForceQuery || resolved.RawQuery != "" {
		p += "?" + resolved.RawQuery
	}
	return p
}

// ambiguousRoot preserves the existing redirect contract across Go patch
// releases: a root that becomes ambiguous during dot-segment reduction is
// rejected, even when net/url goes on to collapse the duplicate separator.
// Escaped bytes are never decoded. The caller has already checked a rooted path.
func ambiguousRoot(escaped string) bool {
	if !strings.Contains(escaped, "//") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(escaped, "/"), "/")
	stack := make([]string, 0, len(parts))
	for i, part := range parts {
		switch part {
		case ".":
		case "..":
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		default:
			stack = append(stack, part)
			continue
		}
		if i == len(parts)-1 {
			stack = append(stack, "")
		}
	}
	return len(stack) > 1 && stack[0] == ""
}
