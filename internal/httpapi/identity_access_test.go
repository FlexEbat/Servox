package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"servox/internal/audit"
	"servox/internal/auth"
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/internal/testutil"
	"servox/internal/validate"
	"strings"
	"testing"
	"time"
)

func TestS3_7APIKeysSeparateFromCookieCredentials(t *testing.T) {
	ctx := t.Context()
	db := testutil.Storage(t)
	key := secrets.New(make([]byte, 32))
	defer key.Wipe()
	svc := auth.New(db, key)
	const session = "synthetic-admin-session"
	now := time.Now()
	hash := sha256.Sum256([]byte(session))
	if e := db.AuthTransaction(ctx, func(tx *store.AuthTx) error {
		u, e := tx.CreateUser(store.NewUser{Profile: validate.UserInput{Username: "owner", Locale: "ru", Timezone: "UTC", Theme: "system"}, Role: store.RoleAdmin}, now)
		if e != nil {
			return e
		}
		if e = tx.SetSeed(u.ID, "synthetic-enabled", true, -1); e != nil {
			return e
		}
		return tx.CreateSession(store.Session{ID: hex.EncodeToString(hash[:]), UserID: u.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), StepUpUntil: now.Add(time.Minute)})
	}); e != nil {
		t.Fatal(e)
	}
	h := New(Options{Auth: svc, MaxBodyBytes: 4096, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	send := func(method, path, data, token, raw string, browser bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://panel.invalid/api/v1/"+path, strings.NewReader(data))
		r.RemoteAddr = "192.0.2.11:4444"
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		if raw != "" {
			r.Header.Set("Cookie", "__Host-servox_session="+raw)
		}
		if browser {
			r.Header.Set("Origin", "https://panel.invalid")
			r.Header.Set("X-Servox-Request", "1")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := send("POST", "tokens", "{\"name\":\"archive-reader\",\"role\":\"admin\",\"ip_allowlist\":[\"192.0.2.0/24\"]}", "", session, true)
	var created struct {
		Item  store.APIToken
		Token string
	}
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &created) != nil || created.Token == "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing single-use response")
	}
	tok := created.Token
	for _, tc := range []struct {
		m, path, body, cookie string
		want                  int
	}{{"GET", "audit?action=token.create", "", "", 200}, {"GET", "audit/verify", "", "", 200}, {"GET", "auth/me", "", "", 200}, {"GET", "tokens", "", "", 403}, {"GET", "settings", "", "", 403}, {"POST", "tokens", "{}", "", 403}, {"POST", "settings/oidc/test", "{}", "", 403}, {"GET", "audit", "", session, 401}, {"POST", "settings/oidc/test", "{}", session, 403}} {
		v := send(tc.m, tc.path, tc.body, tok, tc.cookie, false)
		if v.Code != tc.want || bytes.Contains(v.Body.Bytes(), []byte(tok)) {
			t.Fatalf("%s %s: %d", tc.m, tc.path, v.Code)
		}
	}
	if r := send("POST", "settings/oidc/test", "{}", tok, session, true); r.Code != 401 {
		t.Fatal("mixed browser/bearer credentials accepted for provider test")
	}
	v := send("GET", "tokens", "", "", session, false)
	if v.Code != 200 || !strings.Contains(v.Body.String(), created.Item.Prefix) || strings.Contains(v.Body.String(), tok) {
		t.Fatal("token list secret exposure or missing metadata")
	}
	p, n, e := db.ListAudit(ctx, audit.Filter{Action: "token.create"}, store.Page{Limit: 30})
	if e != nil || n != 2 || p[0].Result != "denied" || p[0].ActorType != "token" || p[1].Result != "ok" || p[1].ActorType != "user" {
		t.Fatal("missing real action and denial audits", n, e)
	}
}
