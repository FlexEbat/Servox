package auth

import (
	"bytes"
	"encoding/base32"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"servox/internal/secrets"
	"servox/internal/store"
	"testing"
	"time"
)

func TestS2_5TOTPStandard(t *testing.T) {
	seed := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	for _, v := range []struct {
		sec  int64
		code string
	}{{59, "287082"}, {1111111109, "081804"}, {1111111111, "050471"}, {1234567890, "005924"}, {2000000000, "279037"}, {20000000000, "353130"}} {
		for _, offset := range []int64{-30, 0, 30} {
			s, ok := matchTOTP(seed, v.code, time.Unix(v.sec+offset, 0))
			if !ok || s != v.sec/30 {
				t.Fatal(v, offset, s, ok)
			}
		}
	}
	for _, v := range []struct {
		seed, code string
		sec        int64
	}{{seed, "287082", 120}, {seed, "abc", 59}, {"!", "287082", 59}} {
		if _, ok := matchTOTP(v.seed, v.code, time.Unix(v.sec, 0)); ok {
			t.Fatal("invalid TOTP")
		}
	}
}

func TestS2_5ChallengeExpiryAttemptsAndSingleUse(t *testing.T) {
	l := fixture(t)
	u := l.account("mfatester", store.RoleViewer)
	_, seed, codes := l.enroll(u)
	login := func() string {
		t.Helper()
		r, e := l.Login(t.Context(), Client{IP: "127.0.0.1"}, u.Username, samplePW)
		if e != nil || r.Pre == "" || r.Session != "" {
			t.Fatal("password stage", e)
		}
		return r.Pre
	}
	c := Client{IP: "127.0.0.1"}
	p := login()
	for range 5 {
		_, e := l.Second(t.Context(), c, p, "bad")
		wantCode(t, e, "totp_invalid")
	}
	_, e := l.Second(t.Context(), c, p, codes[0])
	wantCode(t, e, "unauthenticated")
	p = login()
	l.clock.Advance(5 * time.Minute)
	_, e = l.Second(t.Context(), c, p, codes[0])
	wantCode(t, e, "unauthenticated")
	p = login()
	r, e := l.Second(t.Context(), c, p, l.otp(seed))
	if e != nil || r.Session == "" {
		t.Fatal("TOTP", e)
	}
	_, e = l.Second(t.Context(), c, p, codes[0])
	wantCode(t, e, "unauthenticated")
	p = login()
	_, e = l.Second(t.Context(), c, p, l.otp(seed))
	wantCode(t, e, "totp_invalid")
	r, e = l.Second(t.Context(), c, p, codes[0])
	if e != nil || r.Session == "" {
		t.Fatal(e)
	}
	p = login()
	_, e = l.Second(t.Context(), c, p, codes[0])
	wantCode(t, e, "recovery_code_invalid")
	_, e = l.LocalAdmin(t.Context(), "disable-2fa", u.Username)
	if e != nil {
		t.Fatal(e)
	}
	_, e = l.Second(t.Context(), c, p, codes[1])
	wantCode(t, e, "unauthenticated")
}

func TestS2_6EnrollmentRestrictionsAndRecoveryRotation(t *testing.T) {
	l := fixture(t)
	u := l.account("enrollment", store.RoleAdmin)
	oldSession := l.session(u)
	l.denied(oldSession, "sessions", Input{}, "step_up_required")
	l.denied(oldSession, "users.list", Input{}, "step_up_required")
	l.denied(oldSession, "enable", Input{}, "conflict_state")
	_, seed, codes := l.enroll(u)
	l.denied(oldSession, "me", Input{}, "unauthenticated")
	seen := map[string]bool{}
	for _, v := range codes {
		if !regexp.MustCompile("^[A-Z2-7]{10}$").MatchString(v) || seen[v] {
			t.Fatal("invalid codes")
		}
		seen[v] = true
	}
	if len(seen) != 10 {
		t.Fatal("wrong count")
	}
	next := secrets.New(random(32))
	defer next.Wipe()
	sentinel := errors.New("synthetic rollback")
	for _, fail := range []bool{true, false} {
		l.reopen(l.key, true)
		_, e := l.db.Rekey(t.Context(), l.key, next, func(p string, id int64, v string) (string, error) {
			if fail && p == "meta.recovery_hmac" {
				return "", sentinel
			}
			return secrets.Rewrap(l.key, next, p, id, v)
		})
		if fail {
			if !errors.Is(e, sentinel) {
				t.Fatal(e)
			}
		} else {
			if e != nil {
				t.Fatal(e)
			}
		}
		key := l.key
		if !fail {
			key = next
		}
		l.reopen(key, false)
		idx := 0
		if !fail {
			idx = 1
		}
		l.tx(func(tx *store.AuthTx) error {
			u, _, e := tx.GetUser(u.ID)
			if e != nil {
				return e
			}
			return l.factor(tx, u, codes[idx], l.now())
		})
	}
	for _, f := range []string{"main.db", "main.db-wal"} {
		data, e := os.ReadFile(filepath.Join(l.dir, f)) // #nosec G304 -- Only the two named SQLite files in this test's own private fixture are read.
		if e != nil || len(data) == 0 {
			t.Fatalf("missing test db/WAL %s", f)
		}
		for _, plain := range append(codes, seed, samplePW) {
			if bytes.Contains(data, []byte(plain)) {
				t.Fatalf("plaintext retained in %s", f)
			}
		}
	}
}
