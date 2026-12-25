package testutil

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

type reporter struct {
	testing.TB
	fatal bool
}

func (r *reporter) Fatalf(string, ...any) { r.fatal = true }
func TestReusableResponseAssertions(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-ID", r.Header.Get("X-Request-ID"))
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"error":{"code":"missing"},"request_id":"r"}`))
	})
	w := Request(h, http.MethodGet, "/one", nil, http.Header{"X-Request-Id": {"r"}})
	WantError(t, w, 404, "missing")
	bad := &reporter{TB: t}
	WantError(bad, w, 400, "missing")
	if !bad.fatal {
		t.Fatal("accepted incorrect status")
	}
	w = httptest.NewRecorder()
	w.Header().Set("Location", "/next")
	w.WriteHeader(303)
	WantRedirect(t, w, 303, "/next")
	bad = &reporter{TB: t}
	WantRedirect(bad, w, 303, "/other")
	if !bad.fatal {
		t.Fatal("accepted incorrect destination")
	}
	if Storage(t).SchemaVersion() != 2 {
		t.Fatal("unexpected temporary storage version")
	}
}
