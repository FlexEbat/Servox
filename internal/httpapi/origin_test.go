package httpapi

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestS0A_10OriginAndJSON(t *testing.T) {
	cases := []struct {
		name, origin, mark, bearer, body string
		cookie, chunk                    bool
		want                             int
	}{
		{"valid", "https://panel.test", "1", "", "{\"x\":1}", true, false, 204},
		{"foreign", "https://other.test", "1", "", "{}", true, false, 403},
		{"missing-origin", "", "1", "", "{}", true, false, 403},
		{"missing-mark", "https://panel.test", "", "", "{}", true, false, 403},
		{"bearer-does-not-override-cookie", "", "", "Bearer dummy", "{}", true, false, 403},
		{"bearer-without-cookies", "", "", "Bearer dummy", "{}", false, false, 204},
		{"unknown-field", "https://panel.test", "1", "", "{\"y\":1}", true, false, 400},
		{"trailing", "https://panel.test", "1", "", "{} {}", true, false, 400},
		{"declared-too-large", "https://panel.test", "1", "", strings.Repeat(" ", 33), true, false, 413},
		{"chunked-too-large", "https://panel.test", "1", "", "{}" + strings.Repeat(" ", 31), true, true, 413},
	}
	h := middleware(fixture(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v struct {
			X int `json:"x"`
		}
		if decodeStrict(w, r, &v) {
			w.WriteHeader(204)
		}
	}))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "https://panel.test/test", strings.NewReader(tc.body))
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("X-Servox-Request", tc.mark)
			r.Header.Set("Authorization", tc.bearer)
			if tc.cookie {
				r.Header.Set("Cookie", "servox_session=test")
			}
			if tc.chunk {
				r.ContentLength = -1
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("got %d %s, want %d", w.Code, w.Body.String(), tc.want)
			}
			if w.Code == 400 && !strings.Contains(w.Body.String(), "invalid_json") {
				t.Error(w.Body.String())
			}
		})
	}
}

func TestS0A_10PanicIsPrivate(t *testing.T) {
	var logs bytes.Buffer
	o := fixture()
	o.Log = slog.New(slog.NewJSONHandler(&logs, nil))
	h := middleware(o, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("private details") }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	body, e := io.ReadAll(w.Result().Body)
	if e != nil {
		t.Fatal(e)
	}
	if w.Code != 500 || strings.Contains(string(body), "private") || strings.Contains(logs.String(), "private") || !strings.Contains(logs.String(), w.Header().Get("X-Request-ID")) {
		t.Fatalf("panic result %d %q %q", w.Code, body, logs.String())
	}
}

func TestS0A_10PartialAPIPanicDoesNotCommit(t *testing.T) {
	o := fixture()
	o.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	h := middleware(o, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Private", "sensitive")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("private partial data"))
		panic("test failure")
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/test", nil))
	if w.Code != 500 || w.Body.Len() != 0 || w.Header().Get("X-Private") != "" || w.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("panic exposed partial response: %d %v %q", w.Code, w.Header(), w.Body.String())
	}
}

func TestS0A_10ChunkLimitBeforeRouting(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/api/v1/missing", strings.NewReader(strings.Repeat("x", 33)))
	r.ContentLength = -1
	r.Header.Set("X-Servox-Request", "1")
	r.Header.Set("Origin", "https://panel.test")
	w := httptest.NewRecorder()
	New(fixture()).ServeHTTP(w, r)
	if w.Code != 413 {
		t.Fatalf("got %d, want 413", w.Code)
	}
}

func TestS0A_10OriginComparesSchemeHostAndEffectivePort(t *testing.T) {
	for _, tc := range []struct {
		name, base, target, origin string
		want                       int
	}{
		{"https-default-implicit", "https://panel.example:443", "https://panel.example/api/v1/example", "https://panel.example", 404},
		{"http-default-explicit", "http://panel.example", "http://panel.example/api/v1/example", "http://panel.example:80", 404},
		{"ipv6", "https://[2001:0db8:0:0:0:0:0:1]:443", "https://[2001:db8::1]/api/v1/example", "https://[2001:db8::1]", 404},
		{"host-derived", "", "http://[::1]:80/api/v1/example", "http://[::1]", 404},
		{"nondefault-equal", "https://panel.example:8443", "https://panel.example:8443/api/v1/example", "https://PANEL.EXAMPLE:8443", 404},
		{"nondefault-mismatch", "https://panel.example:8443", "https://panel.example:8443/api/v1/example", "https://panel.example", 403},
		{"different-scheme", "https://panel.example", "https://panel.example/api/v1/example", "http://panel.example", 403},
		{"different-host", "http://panel.example:80", "http://panel.example/api/v1/example", "http://other.example", 403},
		{"ipv6-port-mismatch", "https://[::1]", "https://[::1]/api/v1/example", "https://[::1]:444", 403},
		{"invalid-path", "https://panel.example", "https://panel.example/api/v1/example", "https://panel.example/", 403},
		{"opaque-origin", "https://panel.example", "https://panel.example/api/v1/example", "null", 403},
	} {
		t.Run("BUG-1 "+tc.name, func(t *testing.T) {
			o := fixture()
			o.BaseURL = tc.base
			r := httptest.NewRequest(http.MethodPost, tc.target, nil)
			r.Header.Set("Cookie", "servox_session=test")
			r.Header.Set("X-Servox-Request", "1")
			r.Header.Set("Origin", tc.origin)
			w := httptest.NewRecorder()
			New(o).ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("got %d, want %d", w.Code, tc.want)
			}
		})
	}
}

func TestS0A_10TrustsForwardedSchemeOnlyFromConfiguredPeer(t *testing.T) {
	for _, tc := range []struct {
		name, peer, origin, base string
		behind                   bool
		forwarded                []string
		want                     int
	}{
		{"trusted-tls", "127.0.0.1:19000", "https://panel.example", "", true, []string{"https"}, 404},
		{"trusted-ipv6", "[::1]:19000", "https://panel.example", "", true, []string{"https"}, 404},
		{"untrusted", "192.0.2.3:19000", "https://panel.example", "", true, []string{"https"}, 403},
		{"disabled", "127.0.0.1:19000", "https://panel.example", "", false, []string{"https"}, 403},
		{"no-claim", "127.0.0.1:19000", "https://panel.example", "", true, nil, 403},
		{"ambiguous", "127.0.0.1:19000", "https://panel.example", "", true, []string{"https", "http"}, 403},
		{"list", "127.0.0.1:19000", "https://panel.example", "", true, []string{"https,http"}, 403},
		{"configured-authoritative", "127.0.0.1:19000", "https://panel.example", "https://other.example", true, []string{"https"}, 403},
	} {
		t.Run("BUG-6 "+tc.name, func(t *testing.T) {
			o := fixture()
			o.BaseURL = tc.base
			o.BehindProxy = tc.behind
			o.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
			r := httptest.NewRequest(http.MethodPost, "http://panel.example/api/v1/example", nil)
			r.RemoteAddr = tc.peer
			r.Header.Set("Cookie", "servox_session=test")
			r.Header.Set("X-Servox-Request", "1")
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("X-Forwarded-For", "127.0.0.1")
			for _, v := range tc.forwarded {
				r.Header.Add("X-Forwarded-Proto", v)
			}
			w := httptest.NewRecorder()
			New(o).ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("got %d, want %d", w.Code, tc.want)
			}
		})
	}
}
