package httpapi

import (
	"io"
	"log/slog"
	"net/http/httptest"
	"servox/internal/auth"
	"servox/internal/secrets"
	"servox/internal/testutil"
	"strings"
	"testing"
)

func TestS3_2AuditStorageUnavailableDoesNotClaimSuccess(t *testing.T) {
	s := testutil.Storage(t)
	key := secrets.New(make([]byte, 32))
	defer key.Wipe()
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	h := New(Options{Auth: auth.New(s, key), MaxBodyBytes: 4096, Log: slog.New(slog.NewJSONHandler(io.Discard, nil))})
	for _, mn := range []struct{ m, path string }{{"POST", "tokens"}, {"GET", "auth/me"}} {
		r := httptest.NewRequest(mn.m, "https://panel.invalid/api/v1/"+mn.path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 500 || !strings.Contains(w.Body.String(), "internal_error") {
			t.Fatal("audit storage failure swallowed", w.Code)
		}
	}
	w := httptest.NewRecorder()
	deliverAuth(w, "totp", auth.Result{ClearPre: true}, true, "")
	if w.Code != 204 || len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].Name != "__Host-servox_pre" || w.Result().Cookies()[0].MaxAge != -1 {
		t.Fatal("second factor did not clear just the pre-session")
	}
}
