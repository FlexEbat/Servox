package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func fixture() Options {
	return Options{BaseURL: "https://panel.test", MaxBodyBytes: 32, Assets: fstest.MapFS{"index.html": {Data: []byte("<title>Servox</title>")}, "assets/main.js": {Data: []byte("export {};")}}}
}

func TestS0A_9S0A_11RoutesHeaders(t *testing.T) {
	for _, tc := range []struct {
		path            string
		want            int
		contains, ctype string
	}{{"/", 200, "<title>", "text/html"}, {"/servers/1", 200, "<title>", "text/html"}, {"/servers/1/", 200, "<title>", "text/html"}, {"/assets/main.js", 200, "export", "javascript"}, {"/assets/lost.js", 404, "not_found", "application/json"}, {"/api/v1/missing", 404, "not_found", "application/json"}, {"/healthz", 200, "", ""}, {"/.env", 404, "not_found", "application/json"}, {"/readyz", 404, "not_found", "application/json"}} {
		t.Run(tc.path, func(t *testing.T) {
			r := httptest.NewRequest("GET", tc.path, nil)
			w := httptest.NewRecorder()
			New(fixture()).ServeHTTP(w, r)
			if w.Code != tc.want || !strings.Contains(w.Body.String(), tc.contains) || !strings.Contains(w.Header().Get("Content-Type"), tc.ctype) {
				t.Fatalf("%d %s %s", w.Code, w.Header().Get("Content-Type"), w.Body.String())
			}
			for _, k := range []string{"Content-Security-Policy", "Referrer-Policy", "X-Content-Type-Options", "X-Frame-Options", "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy", "Permissions-Policy", "X-Request-ID"} {
				if w.Header().Get(k) == "" {
					t.Errorf("%s missing", k)
				}
			}
			if w.Code == 404 {
				var body struct {
					Error     struct{ Code, Field string }
					RequestID string `json:"request_id"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Error.Code != "not_found" || body.RequestID != w.Header().Get("X-Request-ID") || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("bad error: %v, %s", err, w.Body.String())
				}
			}
		})
	}
}
