package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/pquerna/otp/totp"
	"log/slog"
	"net/http/httptest"
	"servox/internal/auth"
	"servox/internal/secrets"
	"servox/internal/testutil"
	"strings"
	"testing"
	"time"
)

func TestS2_6EnrollmentAndRecoveryNeverReachRequestLogs(t *testing.T) {
	db := testutil.Storage(t)
	key := secrets.New(bytes.Repeat([]byte{22}, 32))
	s := auth.New(db, key)
	bootstrap, e := s.Bootstrap(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	const pw = "synthetic credential for request logs"
	var logs bytes.Buffer
	h := New(Options{Auth: s, MaxBodyBytes: 8192, Log: slog.New(slog.NewJSONHandler(&logs, nil))})
	var session string
	call := func(path string, data map[string]string, dest any) {
		t.Helper()
		body, _ := json.Marshal(data)
		r := httptest.NewRequest("POST", "http://fixture.test/api/v1/"+path, bytes.NewReader(body))
		r.Header.Set("X-Servox-Request", "1")
		r.Header.Set("Origin", "http://fixture.test")
		if session != "" {
			r.Header.Set("Cookie", "servox_session="+session)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code < 200 || w.Code >= 300 {
			t.Fatalf("%s status=%d", path, w.Code)
		}
		for _, cookie := range w.Result().Cookies() {
			if cookie.Name == "servox_session" {
				session = cookie.Value
			}
		}
		if dest != nil {
			if e := json.Unmarshal(w.Body.Bytes(), dest); e != nil {
				t.Fatal(e)
			}
		}
	}
	call("setup", map[string]string{"token": bootstrap, "username": "sample", "password": pw}, nil)
	call("auth/login", map[string]string{"username": "sample", "password": pw}, nil)
	var en auth.Enrollment
	call("me/totp/setup", map[string]string{}, &en)
	otp, e := totp.GenerateCode(en.Key, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	var result struct {
		Codes []string `json:"recovery_codes"`
	}
	call("me/totp/enable", map[string]string{"code": otp}, &result)
	if len(result.Codes) != 10 {
		t.Fatal("missing recovery codes")
	}
	call("auth/step-up", map[string]string{"password": pw, "code": result.Codes[0]}, nil)
	secretsSeen := append([]string{bootstrap, pw, en.Key, en.QR, session}, result.Codes...)
	call("me/recovery-codes", map[string]string{}, &result)
	secretsSeen = append(secretsSeen, result.Codes...)
	for _, v := range secretsSeen {
		if strings.Contains(logs.String(), v) {
			t.Fatal("private value in authentication events")
		}
	}
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var event map[string]any
		if e := json.Unmarshal([]byte(line), &event); e != nil {
			t.Fatal(e)
		}
		for k, v := range event {
			switch k {
			case "time", "level", "msg", "action", "success", "request_id":
			default:
				t.Fatalf("unexpected authentication-event attribute: %s", k)
			}
			if fmt.Sprint(v) == otp {
				t.Fatal("factor in request event")
			}
		}
		n++
	}
	if n != 6 {
		t.Fatalf("expected six audited operations, saw %d", n)
	}
}
