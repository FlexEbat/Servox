package httpapi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestPendingStatusAndFaultResponses(t *testing.T) {
	o := fixture()
	h := middleware(o, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(201)
		w.WriteHeader(202)
		_, _ = io.WriteString(w, "created")
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/test", nil))
	if w.Code != 201 || w.Body.String() != "created" {
		t.Fatalf("first status lost: %d %q", w.Code, w.Body.String())
	}
	o.Log = nil
	h = middleware(o, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("private fixture") }))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/test", nil))
	if w.Code != 500 || strings.Contains(w.Body.String(), "private fixture") {
		t.Fatal("unexpected failure response")
	}
	w = httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"name":"long"}`))
	r.Body = http.MaxBytesReader(w, r.Body, 2)
	var data struct{ Name string }
	if decodeStrict(w, r, &data) || w.Code != 413 {
		t.Fatalf("expected size error, got %d", w.Code)
	}
}
func TestDirectAndForwardedSchemesMatchTransport(t *testing.T) {
	for _, tc := range []struct {
		url, remote, scheme string
		want                bool
	}{
		{"https://panel.test", "127.0.0.1:4231", "", true}, {"http://panel.test", "127.0.0.1:4231", "http", true},
		{"https://panel.test", "127.0.0.1:4231", "http", false}, {"http://panel.test", "unknown", "", true},
	} {
		r := httptest.NewRequest(http.MethodPost, tc.url+"/api/v1/test", nil)
		r.RemoteAddr = tc.remote
		r.Header.Set("Origin", tc.url)
		r.Header.Set("X-Servox-Request", "1")
		if tc.scheme != "" {
			r.Header.Set("X-Forwarded-Proto", tc.scheme)
		}
		o := Options{BehindProxy: true, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
		if got := allowedMutation(r, o); got != tc.want {
			t.Errorf("%+v => %t", tc, got)
		}
	}
}
