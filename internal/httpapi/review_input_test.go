package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"servox/internal/auth"
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/internal/testutil"
	"servox/internal/validate"
	"strings"
	"sync"
	"testing"
	"time"
)

type checkedProfile struct {
	db           *store.Store
	handler      http.Handler
	user         store.User
	cookie, hash string
}

func profileFixture(t *testing.T, role store.Role) checkedProfile {
	t.Helper()
	db := testutil.Storage(t)
	key := secrets.New(bytes.Repeat([]byte{7}, 32))
	t.Cleanup(key.Wipe)
	f := checkedProfile{db: db, cookie: "synthetic-profile-session"}
	d := sha256.Sum256([]byte(f.cookie))
	f.hash = hex.EncodeToString(d[:])
	now := time.Now()
	err := db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
		var e error
		f.user, e = tx.CreateUser(store.NewUser{Role: role, Profile: validate.UserInput{Username: "profile", DisplayName: "Original", Theme: "system", Locale: "ru", Timezone: "UTC"}}, now)
		if e != nil {
			return e
		}
		if e = tx.SetSeed(f.user.ID, "fixture-unused", true, 0); e != nil {
			return e
		}
		return tx.CreateSession(store.Session{ID: f.hash, UserID: f.user.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), StepUpUntil: now.Add(5 * time.Minute)})
	})
	if err != nil {
		t.Fatal(err)
	}
	f.handler = New(Options{Auth: auth.New(db, key), MaxBodyBytes: 256, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	return f
}
func (f checkedProfile) request(method, path string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, "http://sample.test/api/v1/"+path, body)
	r.Header.Set("X-Servox-Request", "1")
	r.Header.Set("Origin", "http://sample.test")
	r.Header.Set("Cookie", "servox_session="+f.cookie)
	return r
}
func (f checkedProfile) inspect(t *testing.T) {
	t.Helper()
	e := f.db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
		u, ok, e := tx.GetUser(f.user.ID)
		if e == nil && (!ok || u.DisplayName != "Original" || u.PasswordHash != f.user.PasswordHash || u.MustChangePassword) {
			t.Fatal("invalid request modified the profile")
		}
		if e != nil {
			return e
		}
		n, e := tx.CountUsers()
		if e == nil && n != 1 {
			t.Fatal("invalid request created an account")
		}
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
}
func TestS2_12RejectWrongJSONTypes(t *testing.T) {
	t.Run("BUG-26: explicit non-string JSON fields do not mutate data", func(t *testing.T) {
		const fields = "token username password new_password code role display_name email locale timezone theme"
		for _, field := range strings.Fields(fields) {
			for _, val := range []string{"null", "7", "true", "{}", "[]"} {
				q := httptest.NewRequest("POST", "/api/v1/test", strings.NewReader(fmt.Sprintf("{%q:%s}", field, val)))
				_, e := readInput(q, route{fields: fields}, "")
				if e == nil || auth.MapError(e).Status != 400 {
					t.Fatalf("did not reject non-string %s = %s", field, val)
				}
			}
		}
		f := profileFixture(t, store.RoleAdmin)
		for _, tc := range []struct{ method, path, body string }{{"PATCH", "me", "{\"display_name\":7}"}, {"PATCH", "me", "{\"display_name\":null}"}, {"POST", fmt.Sprintf("users/%d/reset-password", f.user.ID), "{\"password\":null}"}, {"POST", "users", "{\"username\":\"sample-user\",\"password\":false}"}, {"POST", "users", "{\"username\":\"sample-user\",\"password\":null}"}} {
			w := httptest.NewRecorder()
			f.handler.ServeHTTP(w, f.request(tc.method, tc.path, strings.NewReader(tc.body)))
			if w.Code != 400 {
				t.Fatalf("%s %s: %d", tc.method, tc.path, w.Code)
			}
			f.inspect(t)
		}
	})
}

type holdBody struct {
	data                     *strings.Reader
	started, release, closed chan struct{}
	first, closeOnce         sync.Once
}

func (b *holdBody) Read(p []byte) (int, error) {
	b.first.Do(func() { close(b.started); <-b.release })
	return b.data.Read(p)
}
func (b *holdBody) Close() error { b.closeOnce.Do(func() { close(b.closed) }); return nil }
func TestS2_9ReadClientInputOutsideWriter(t *testing.T) {
	t.Run("BUG-27: pending input holds no database transaction and cannot retain revoked privileges", func(t *testing.T) {
		for _, length := range []int64{24, -1} {
			t.Run(fmt.Sprint(length), func(t *testing.T) {
				f := profileFixture(t, store.RoleAdmin)
				b := &holdBody{data: strings.NewReader("{\"display_name\":\"Edited\"}"), started: make(chan struct{}), release: make(chan struct{}), closed: make(chan struct{})}
				r := f.request("PATCH", "me", nil)
				r.Body = b
				r.ContentLength = length
				w := httptest.NewRecorder()
				done := make(chan struct{})
				go func() { defer close(done); f.handler.ServeHTTP(w, r) }()
				select {
				case <-b.started:
				case <-time.After(5 * time.Second):
					close(b.release)
					<-done
					t.Fatal("reader not reached")
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				e := f.db.AuthTransaction(ctx, func(tx *store.AuthTx) error { _, e := tx.DeleteSession(f.hash, f.user.ID); return e })
				cancel()
				close(b.release)
				<-done
				if e != nil {
					t.Fatal("another local operation could not complete while input was pending:", e)
				}
				if w.Code != 401 {
					t.Fatal("authorization not repeated after body arrival:", w.Code)
				}
				select {
				case <-b.closed:
				default:
					t.Fatal("original request body was not closed")
				}
				f.inspect(t)
			})
		}
		f := profileFixture(t, store.RoleAdmin)
		r := f.request("PATCH", "me", strings.NewReader("{"))
		r.Header.Del("Cookie")
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		if w.Code != 401 {
			t.Fatal("invalid JSON changed anonymous status", w.Code)
		}
		viewer := profileFixture(t, store.RoleViewer)
		w = httptest.NewRecorder()
		viewer.handler.ServeHTTP(w, viewer.request("POST", "users", strings.NewReader("{")))
		if w.Code != 403 {
			t.Fatalf("invalid JSON changed forbidden status: %d", w.Code)
		}
		for _, tc := range []struct {
			name string
			body io.Reader
			code int
		}{{"bounded", strings.NewReader(strings.Repeat(" ", 300)), 413}, {"read error", unreadableBody{}, 400}} {
			r := f.request("PATCH", "me", nil)
			r.Body = io.NopCloser(tc.body)
			r.ContentLength = 1
			w := httptest.NewRecorder()
			f.handler.ServeHTTP(w, r)
			if w.Code != tc.code {
				t.Fatalf("%s status %d", tc.name, w.Code)
			}
			f.inspect(t)
		}

	})
}
