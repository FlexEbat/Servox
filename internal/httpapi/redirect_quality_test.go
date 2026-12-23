package httpapi

import (
	"strings"
	"testing"
)

func TestSafeRedirectCanonicalRootAndBoundaries(t *testing.T) {
	limit := "/" + strings.Repeat("ж", 2047)
	for _, tc := range []struct{ input, want string }{
		{"/.", "/"}, {"/a/..", "/"}, {"/a/../?", "/?"}, {"/a/../../?tab=overview#unused", "/?tab=overview"},
		{"/%zz", "/fallback"}, {"/\xff", "/fallback"}, {limit, "/" + strings.Repeat("%D0%B6", 2047)}, {limit + "ж", "/fallback"}, {"/?", "/?"},
	} {
		if got := safeRedirect(tc.input, "/fallback"); got != tc.want {
			t.Errorf("path %.40q => %.40q; want %.40q", tc.input, got, tc.want)
		}
	}
}

func TestRedirectKeepsOrdinaryInteriorSeparatorsAndQuery(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"/one//two", "/one//two"}, {"/one//.", "/one//"}, {"/one//two/..", "/one//"},
		{"/../one//two?q=yes#section", "/one//two?q=yes"},
	} {
		if got := safeRedirect(tc.in, "/home"); got != tc.want {
			t.Fatalf("%q => %q; want %q", tc.in, got, tc.want)
		}
	}
}
