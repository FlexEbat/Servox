// Package testutil provides isolated stores, deterministic clocks, and in-process requests.
package testutil

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"servox/internal/store"
	"sync"
	"testing"
	"time"
)

func Storage(t testing.TB) *store.Store {
	t.Helper()
	s, e := store.Open(filepath.Join(t.TempDir(), "state"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := s.Close(); e != nil {
			t.Error(e) // servox-cov:uncovered: The temporary real SQLite store lacks a controllable underlying close failure in cleanup.
		}
	})
	return s
}

type Clock struct {
	mu  sync.Mutex
	now time.Time
}

func NewClock(now time.Time) *Clock { return &Clock{now: now.UTC()} }
func (c *Clock) Now() time.Time     { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *Clock) Advance(delta time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(delta)
}
func Request(h http.Handler, method, url string, body io.Reader, headers http.Header) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, url, body)
	for k, v := range headers {
		r.Header[k] = append([]string(nil), v...)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func WantError(t testing.TB, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var payload struct {
		Error struct {
			Code string `json:"code"`
		}
		RequestID string `json:"request_id"`
	}
	if e := json.Unmarshal(w.Body.Bytes(), &payload); e != nil || w.Code != status || payload.Error.Code != code || payload.RequestID == "" || w.Header().Get("X-Request-ID") != payload.RequestID {
		t.Fatalf("expected %d %s, got %d %s", status, code, w.Code, w.Body.String())
	}
}
func WantRedirect(t testing.TB, w *httptest.ResponseRecorder, status int, target string) {
	t.Helper()
	if w.Code != status || w.Header().Get("Location") != target {
		t.Fatalf("expected redirect %d %q, got %d %q", status, target, w.Code, w.Header().Get("Location"))
	}
}
