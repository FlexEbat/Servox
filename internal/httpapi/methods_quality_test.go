package httpapi

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

type unreadableBody struct{}

func (unreadableBody) Read([]byte) (int, error) { return 0, errors.New("body unavailable") }
func TestResourceMethodsAndShortResponses(t *testing.T) {
	o := fixture()
	o.Assets = fstest.MapFS{"plain.txt": {Data: []byte("plain")}}
	for _, p := range []string{"/healthz", "/plain.txt"} {
		r := httptest.NewRequest(http.MethodPost, p, nil)
		r.Header.Set("Authorization", "Bearer fixture")
		w := httptest.NewRecorder()
		New(o).ServeHTTP(w, r)
		if w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
			t.Fatalf("POST %s = %d, %s", p, w.Code, w.Header().Get("Allow"))
		}
	}
	r := httptest.NewRequest(http.MethodHead, "/plain.txt", nil)
	w := httptest.NewRecorder()
	New(o).ServeHTTP(w, r)
	if w.Code != 200 || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("HEAD: %#v", w)
	}
	for _, content := range []string{"", "value"} {
		h := middleware(o, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if content != "" {
				_, _ = io.WriteString(w, content)
			}
		}))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/test", nil))
		if w.Code != 200 || w.Body.String() != content {
			t.Fatalf("buffered response %q: %#v", content, w)
		}
	}
}
func TestUnknownLengthBodiesRespectReadErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		body io.Reader
		code int
	}{{"valid", strings.NewReader("ok"), 200}, {"not readable", unreadableBody{}, 400}} {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/test", tc.body)
		r.ContentLength = -1
		r.Header.Set("Authorization", "Bearer fixture")
		h := middleware(fixture(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, e := io.ReadAll(r.Body)
			if e != nil || string(b) != "ok" {
				t.Errorf("restored body = %q, %v", b, e)
			}
			w.WriteHeader(200)
		}))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Fatalf("%s: %d", tc.name, w.Code)
		}
	}
}
