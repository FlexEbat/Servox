package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/pquerna/otp/totp"
	"net/http"
	"net/http/httptest"
	"servox/internal/auth"
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/internal/testutil"
	"strings"
	"testing"
	"time"
)

func TestS2_5HTTPSecondStageAndRateHeaders(t *testing.T) {
	db := testutil.Storage(t)
	key := secrets.New(bytes.Repeat([]byte{9}, 32))
	s := auth.New(db, key)
	ctx := t.Context()
	setup, e := s.Bootstrap(ctx)
	if e != nil {
		t.Fatal(e)
	}
	r, e := s.Setup(ctx, setup, "sample", "verified sample password")
	if e != nil {
		t.Fatal(e)
	}
	u := r.Data.(store.UserView)
	const seed = "JBSWY3DPEHPK3PXP"
	enc, e := secrets.Seal(key, "user.totp_secret_enc", u.ID, secrets.New([]byte(seed)))
	if e != nil {
		t.Fatal(e)
	}
	if e = db.AuthTransaction(ctx, func(tx *store.AuthTx) error { return tx.SetSeed(u.ID, enc, true, -1) }); e != nil {
		t.Fatal(e)
	}
	o := Options{Auth: s, MaxBodyBytes: 4096}
	h := New(o)
	call := func(method, path, body, cookie string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://sample.test/api/v1/"+path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:2020"
		r.Header.Set("X-Servox-Request", "1")
		r.Header.Set("Origin", "http://sample.test")
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := call("POST", "auth/me", "", ""); w.Code != 405 {
		t.Fatal(w.Code)
	}
	if w := call("GET", "unknown", "", ""); w.Code != 404 {
		t.Fatal(w.Code)
	}
	w := call("POST", "auth/login", `{"username":"sample","password":"verified sample password"}`, "")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var pre string
	for _, c := range w.Result().Cookies() {
		if c.Name == "servox_pre" {
			pre = c.Value
		}
	}
	if pre == "" {
		t.Fatal("missing pre-session")
	}
	code, e := totp.GenerateCode(seed, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	w = call("POST", "auth/totp", fmt.Sprintf("{\"code\":%q}", code), "servox_pre="+pre)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var raw string
	for _, c := range w.Result().Cookies() {
		if c.Name == "servox_session" {
			raw = c.Value
		}
	}
	if raw == "" {
		t.Fatal("missing session")
	}
	sum := sha256.Sum256([]byte(raw))
	if _, ok, e := db.GetSession(ctx, hex.EncodeToString(sum[:])); e != nil || !ok {
		t.Fatal("missing stored digest")
	}
	for range 10 {
		if _, e = db.BumpLoginAttempt(ctx, "127.0.0.1", time.Now()); e != nil {
			t.Fatal(e)
		}
	}
	w = call("POST", "auth/login", "{}", "")
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatal(w.Code, w.Header())
	}
	for _, body := range []string{"", "   "} {
		q := httptest.NewRequest("GET", "/api/v1/auth/me", strings.NewReader(body))
		if _, e := readInput(q, route{}, ""); e != nil {
			t.Fatal(e)
		}
	}
	q := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	q.Body = nil
	if _, e := readInput(q, route{}, ""); e != nil {
		t.Fatal(e)
	}
	q.Body = http.NoBody
	if _, e := readInput(q, route{}, ""); e != nil {
		t.Fatal(e)
	}
}
