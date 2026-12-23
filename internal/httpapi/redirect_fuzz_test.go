package httpapi

import (
	"net/http"
	"net/url"
	"servox/internal/testutil"
	"strings"
	"testing"
	"unicode"
)

func FuzzS0A_12RedirectStaysLocal(f *testing.F) {
	for _, s := range []string{"", "/a/../panel?q=calendar#week", "//outside.invalid", "/nested", "/q?encoded=%2F", "/a\x01"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := safeRedirect(s)
		u, e := url.Parse(got)
		if e != nil || u.Host != "" || u.IsAbs() || u.Fragment != "" || !strings.HasPrefix(got, "/") || strings.HasPrefix(got, "//") || strings.Contains(got, "\\") || strings.IndexFunc(got, unicode.IsControl) != -1 {
			t.Fatalf("nonlocal redirect %q", got)
		}
	})
}
func TestS0A_12RedirectHelper(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// #nosec G710 -- This in-memory test passes the query through safeRedirect, whose local-only contract is fuzz-tested above.
		http.Redirect(w, r, safeRedirect(r.URL.Query().Get("next")), http.StatusSeeOther)
	})
	w := testutil.Request(h, http.MethodGet, "/test?next=%2Fexample", nil, nil)
	testutil.WantRedirect(t, w, http.StatusSeeOther, "/example")
}
