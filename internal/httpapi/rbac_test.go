package httpapi

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"servox/internal/auth"
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/internal/testutil"
	"servox/internal/validate"
	"strings"
	"testing"
	"time"
)

func TestS2_9ServerPermissionMatrix(t *testing.T) {
	db := testutil.Storage(t)
	key := secrets.New(bytes.Repeat([]byte{7}, 32))
	defer key.Wipe()
	if e := db.CheckKey(t.Context(), key); e != nil {
		t.Fatal(e)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	o := Options{Auth: auth.New(db, key), MaxBodyBytes: 4096, Log: log}
	handler := New(o)
	accounts := map[string]store.User{}
	for _, r := range []store.Role{store.RoleViewer, store.RoleOperator, store.RoleAdmin} {
		e := db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
			u, e := tx.CreateUser(store.NewUser{Profile: validate.UserInput{Username: string(r), Locale: "ru", Theme: "system", Timezone: "UTC"}, Role: r}, time.Now())
			if e != nil {
				return e
			}
			if e = tx.SetSeed(u.ID, "fixture-unused-for-matrix", true, 0); e == nil {
				accounts[string(r)] = u
			}
			return e
		})
		if e != nil {
			t.Fatal(e)
		}
	}
	const (
		public = iota
		viewer
		operator
		admin
	)
	cases := []struct {
		method, path     string
		minimum, allowed int
	}{
		{"GET", "setup/status", public, 200},
		{"POST", "setup", public, 404},
		{"POST", "auth/login", public, 401},
		{"POST", "auth/totp", public, 401},
		{"POST", "auth/logout", viewer, 204},
		{"GET", "auth/me", viewer, 200},
		{"POST", "auth/step-up", viewer, 401},
		{"PATCH", "me", viewer, 200},
		{"PUT", "me/password", viewer, 401},
		{"POST", "me/totp/setup", viewer, 409},
		{"POST", "me/totp/enable", viewer, 409},
		{"POST", "me/totp/disable", viewer, 403},
		{"POST", "me/recovery-codes", viewer, 403},
		{"GET", "me/sessions", viewer, 200},
		{"DELETE", "me/sessions/nonexistent", viewer, 404},
		{"GET", "users", admin, 200},
		{"POST", "users", admin, 403},
		{"GET", "users/999", admin, 404},
		{"PATCH", "users/999", admin, 404},
		{"DELETE", "users/999", admin, 404},
		{"POST", "users/999/unlock", admin, 404},
		{"POST", "users/999/reset-password", admin, 404},
		{"POST", "users/999/totp-reset", admin, 404},
		{"GET", "auth/oidc/start", public, 404},
		{"GET", "auth/oidc/callback", public, 401},
		{"GET", "audit", admin, 200},
		{"GET", "audit/verify", admin, 200},
		{"GET", "tokens", viewer, 200},
		{"POST", "tokens", viewer, 400},
		{"DELETE", "tokens/999", viewer, 404},
		{"GET", "settings", admin, 200},
		{"PATCH", "settings", admin, 403},
		{"GET", "settings/oidc", admin, 200},
		{"PUT", "settings/oidc", admin, 403},
		{"POST", "settings/oidc/test", admin, 403},
		{"GET", "groups", viewer, 200},
		{"POST", "groups", admin, 400},
		{"PATCH", "groups/999", admin, 400},
		{"DELETE", "groups/999", admin, 404},
		{"GET", "tags", viewer, 200},
		{"GET", "servers", viewer, 200},
		{"POST", "servers", admin, 400},
		{"GET", "servers/999", viewer, 404},
		{"PATCH", "servers/999", admin, 400},
		{"DELETE", "servers/999", admin, 403},
		{"PUT", "servers/999/maintenance", operator, 400},
		{"PUT", "servers/maintenance", operator, 400},
		{"POST", "servers/hostkey-scan", admin, 403},
		{"POST", "servers/999/hostkey/accept", admin, 403},
		{"POST", "servers/999/verify-access", admin, 403},
		{"POST", "servers/999/facts/inspect", admin, 403},
		{"GET", "servers/999/service-key", admin, 403},
		{"POST", "servers/999/service-key", admin, 403},
		{"DELETE", "servers/999/service-key", admin, 403},
		{"POST", "servers/999/service-key/verify", admin, 403},
		{"GET", "servers/999/service-key/candidate", admin, 403},
		{"POST", "servers/999/service-key/candidate", admin, 403},
		{"DELETE", "servers/999/service-key/candidate", admin, 403},
		{"POST", "servers/999/service-key/candidate/verify", admin, 403},
		{"POST", "servers/999/service-key/candidate/promote", admin, 403},
	}
	t.Run("BUG-40: every registered route has one explicit permission case", func(t *testing.T) {
		seen := make(map[string]bool, len(cases))
		for _, c := range cases {
			matched, _, ok := matchRoute("/api/v1/"+c.path, c.method)
			if !ok || matched.method != c.method {
				t.Fatalf("no matching route for %s %s", c.method, c.path)
			}
			key := matched.method + " " + matched.path
			if seen[key] {
				t.Fatalf("duplicate permission case for %s", key)
			}
			seen[key] = true
		}
		if len(cases) != len(authRoutes) {
			t.Fatal("unreviewed route omitted from matrix")
		}
		for _, r := range authRoutes {
			if !seen[r.method+" "+r.path] {
				t.Fatalf("unreviewed route %s %s", r.method, r.path)
			}
		}
	})
	for level, role := range []string{"anonymous", "viewer", "operator", "admin"} {
		for i, c := range cases {
			t.Run(role+"/"+c.method+"/"+c.path, func(t *testing.T) {
				raw := fmt.Sprintf("synthetic-%s-%d", role, i)
				if u, ok := accounts[role]; ok {
					hash := sha256.Sum256([]byte(raw))
					now := time.Now()
					e := db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
						return tx.CreateSession(store.Session{ID: hex.EncodeToString(hash[:]), UserID: u.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)})
					})
					if e != nil {
						t.Fatal(e)
					}
				}
				origin, cookie := "http://example.test", "servox_session="
				if c.path == "servers/999/verify-access" || c.path == "servers/999/facts/inspect" || c.path == "servers/999/service-key" || c.path == "servers/999/service-key/verify" || strings.HasPrefix(c.path, "servers/999/service-key/candidate") {
					origin, cookie = "https://example.test", "__Host-servox_session="
				}
				r := httptest.NewRequest(c.method, origin+"/api/v1/"+c.path, strings.NewReader("{}"))
				r.Header.Set("Origin", origin)
				r.Header.Set("X-Servox-Request", "1")
				if role != "anonymous" {
					r.Header.Set("Cookie", cookie+raw)
				}
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				status := c.allowed
				code := ""
				if c.minimum != public {
					if level == public {
						status, code = 401, "unauthenticated"
					} else if level < c.minimum {
						status, code = 403, "forbidden"
					} else if status == 403 {
						code = "step_up_required"
					}
				}
				if w.Code != status {
					t.Fatalf("status %d expected %d", w.Code, status)
				}
				if code != "" {
					var result errorEnvelope
					if e := json.Unmarshal(w.Body.Bytes(), &result); e != nil || result.Error.Code != code {
						t.Fatalf("error %v %s", e, result.Error.Code)
					}
				}
			})
		}
	}
}
func TestS2_3HTTPIndistinguishableAndCookieOrigin(t *testing.T) {
	db := testutil.Storage(t)
	key := secrets.New(bytes.Repeat([]byte{1}, 32))
	service := auth.New(db, key)
	raw, e := service.Bootstrap(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	var logs bytes.Buffer
	o := Options{Auth: service, MaxBodyBytes: 4096, Log: slog.New(slog.NewJSONHandler(&logs, nil))}
	h := New(o)
	call := func(path, body string, headers map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://sample.test/api/v1/"+path, strings.NewReader(body))
		r.Header.Set("Origin", "https://sample.test")
		r.Header.Set("X-Servox-Request", "1")
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	made := call("setup", fmt.Sprintf("{\"token\":%q,\"username\":\"owner\",\"password\":\"sample-password\"}", raw), nil)
	if made.Code != 201 {
		t.Fatal(made.Code, made.Body.String())
	}
	var first apiFailure
	for _, name := range []string{"owner", "absent"} {
		w := call("auth/login", fmt.Sprintf("{\"username\":%q,\"password\":\"sample-mismatch\"}", name), nil)
		var env errorEnvelope
		_ = json.Unmarshal(w.Body.Bytes(), &env)
		if w.Code != 401 || env.Error.Code != "invalid_credentials" || env.RequestID == "" {
			t.Fatal(w.Code, env)
		}
		if name == "owner" {
			first = env.Error
		} else if env.Error != first {
			t.Fatal("different errors")
		}
	}
	for _, x := range []map[string]string{{"Origin": "https://other.invalid"}, {"Authorization": "Bearer fixture", "Origin": ""}, {"X-Servox-Request": ""}} {
		if w := call("auth/login", "{}", x); w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	w := call("auth/login", "{\"username\":\"owner\",\"password\":\"sample-password\"}", nil)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var session string
	for _, c := range w.Result().Cookies() {
		if c.Name == "__Host-servox_session" {
			session = c.Value
			if c.MaxAge != 0 || c.Path != "/" || !c.Secure || !c.HttpOnly || c.Domain != "" || c.SameSite != http.SameSiteStrictMode {
				t.Fatalf("unsafe cookie attributes")
			}
		}
	}
	if session == "" {
		t.Fatal("no session")
	}
	for _, secret := range []string{raw, session, "sample-mismatch", "sample-password"} {
		if strings.Contains(logs.String(), secret) {
			t.Fatal("secret in request log")
		}
	}
}
func TestS2_7CookieAndTrustedPeer(t *testing.T) {
	for _, secure := range []bool{false, true} {
		for _, base := range []string{"servox_pre", "servox_session"} {
			for _, clearCookie := range []bool{false, true} {
				w := httptest.NewRecorder()
				accessCookie(w, base, "value", secure, clearCookie)
				c := w.Result().Cookies()[0]
				if c.Secure != secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || (strings.HasPrefix(c.Name, "__Host-") != secure) || c.Domain != "" || secure && c.Path != "/" || !secure && base == "servox_pre" && c.Path != "/api/v1/auth" || clearCookie && c.MaxAge != -1 || !clearCookie && base == "servox_pre" && c.MaxAge != 300 {
					t.Fatal("cookie contract", base, secure, clearCookie)
				}
				r := httptest.NewRequest("GET", "http://panel.test/", nil)
				r.AddCookie(c)
				if readCookie(r, base, secure) != "value" {
					t.Fatal("missing")
				}
				r.AddCookie(c)
				if readCookie(r, base, secure) != "" {
					t.Fatal("duplicate cookie accepted")
				}
			}
		}
	}
	r := httptest.NewRequest("GET", "http://panel.test/", nil)
	r.RemoteAddr = "127.0.0.1:20"
	o := Options{BehindProxy: true, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-For", "192.0.2.100, 198.51.100.2, 127.0.0.4")
	if requestIP(r, o) != "198.51.100.2" || !secureRequest(r, o) {
		t.Fatal("trusted chain")
	}
	r.RemoteAddr = "198.51.100.1:25"
	if requestIP(r, o) != "198.51.100.1" || secureRequest(r, o) {
		t.Fatal("untrusted peer")
	}
	r.RemoteAddr = "127.0.0.1:15"
	r.Header.Set("X-Forwarded-For", "unknown")
	if requestIP(r, o) != "127.0.0.1" {
		t.Fatal("malformed chain")
	}
	r.RemoteAddr = "bad"
	if requestIP(r, o) != "unknown" {
		t.Fatal("malformed transport address")
	}
	r.TLS = &tls.ConnectionState{}
	if !secureRequest(r, Options{}) {
		t.Fatal("TLS connection")
	}
}
func TestS2_12StrictRouteInputs(t *testing.T) {
	r := route{op: "sessions", fields: "role username password code token display_name locale theme email timezone disabled new_password"}
	bad := []string{"[]", "{", "{bad}", "{\"unknown\":1}", "{\"role\":\"viewer\",\"role\":\"admin\"}", "{\"disabled\":null}", "{\"disabled\":1}", "{\"disabled\":\"false\"}", "{\"role\":", "{\"role\":3", "{}{}"}
	for _, raw := range bad {
		q := httptest.NewRequest("POST", "/api/v1/test", strings.NewReader(raw))
		if _, e := readInput(q, r, ""); e == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	q := httptest.NewRequest("GET", "/api/v1/users?limit=7&limit=5&offset=2", strings.NewReader("{\"username\":\"sample\",\"role\":\"admin\",\"display_name\":\"D\",\"locale\":\"ru\",\"timezone\":\"UTC\",\"disabled\":true,\"theme\":\"dark\",\"email\":\"a@example.test\",\"new_password\":\"sample\",\"token\":\"sample\",\"password\":\"sample\",\"code\":\"sample\"}"))
	in, e := readInput(q, r, "3")
	if e != nil || in.ID != "3" || in.Page.Limit != 7 || in.Page.Offset != 2 || in.Username != "sample" || *in.Role != "admin" || !*in.Disabled {
		t.Fatal(in, e)
	}
	for _, v := range []string{"limit=201", "limit=0", "offset=-1", "limit=x"} {
		q := httptest.NewRequest("GET", "/api/v1/users?"+v, nil)
		if _, e := readInput(q, r, ""); e == nil {
			t.Fatal(v)
		}
	}
}
