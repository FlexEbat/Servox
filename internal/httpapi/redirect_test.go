package httpapi

import (
	"strings"
	"testing"
)

func TestS0A_12SafeRedirect(t *testing.T) {
	for _, tc := range []struct {
		v    any
		want string
	}{{nil, "/home"}, {2, "/home"}, {"", "/home"}, {"/", "/"}, {"//else.test", "/home"}, {"https://else.test", "/home"}, {"/\\outside", "/home"}, {"/a\n", "/home"}, {"/" + strings.Repeat("a", 2048), "/home"}, {"/a/b?q=x#location", "/a/b?q=x"}, {"/a/../b", "/b"}, {"/a/..//other", "/home"}, {"/%2Fencoded", "/%2Fencoded"}} {
		if got := safeRedirect(tc.v, "/home"); got != tc.want {
			t.Errorf("%q => %q; want %q", tc.v, got, tc.want)
		}
	}
}

func TestS0A_12DefaultRedirect(t *testing.T) {
	if got := safeRedirect(nil); got != "/" {
		t.Fatal(got)
	}
}
