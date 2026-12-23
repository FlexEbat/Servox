package httpapi

import (
	"net/http"
	"regexp"
	"servox/internal/testutil"
	"strings"
	"testing"
	"testing/fstest"
)

func TestS0A_9StyleNonceIsDocumentSpecific(t *testing.T) {
	o := fixture()
	o.Assets = fstest.MapFS{"index.html": {Data: []byte(`<meta name="servox-style" nonce="SERVOX_STYLE_NONCE">`)}, "assets/a.js": {Data: []byte("export {}")}}
	h := New(o)
	last := ""
	for _, path := range []string{"/", "/client/path", "/assets/a.js", "/api/v1/no", "/absent.css"} {
		w := testutil.Request(h, http.MethodGet, path, nil, nil)
		policy := w.Header().Get("Content-Security-Policy")
		if strings.Contains(policy, "unsafe-inline") || !strings.Contains(policy, "script-src 'self';") {
			t.Fatalf("incorrect CSP %q", policy)
		}
		m := regexp.MustCompile(`style-src 'self' 'nonce-([A-Z2-7]+)';`).FindStringSubmatch(policy)
		if path == "/" || path == "/client/path" {
			if len(m) != 2 || len(m[1]) < 24 || m[1] == last || m[1] == w.Header().Get("X-Request-ID") || !strings.Contains(w.Body.String(), `nonce="`+m[1]+`"`) || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("invalid document nonce at %s", path)
			}
			last = m[1]
		} else if m != nil {
			t.Fatalf("style nonce leaked outside document at %s", path)
		}
		if strings.HasPrefix(path, "/api/") {
			testutil.WantError(t, w, 404, "not_found")
		}
	}
}
