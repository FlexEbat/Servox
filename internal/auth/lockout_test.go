package auth

import (
	"servox/internal/store"
	"testing"
	"time"
)

func TestS2_4DurableAccountAndIPAddressLimits(t *testing.T) {
	l := fixture(t)
	u := l.account("tester", store.RoleViewer)
	ctx := t.Context()
	for level := 1; level <= 2; level++ {
		for range 5 {
			_, e := l.Login(ctx, Client{IP: "127.0.0.1"}, u.Username, "fixture mismatch")
			wantCode(t, e, "invalid_credentials")
		}
		current := l.read(u.ID)
		if current.Level != level || !current.LockedUntil.Equal(l.now().Add(time.Duration(level)*15*time.Minute)) {
			t.Fatal("wrong progressive lock")
		}
		l.reopen(l.key, false)
		_, e := l.Login(ctx, Client{IP: "127.0.0.1"}, u.Username, samplePW)
		wantCode(t, e, "invalid_credentials")
		l.clock.Advance(time.Duration(level) * 15 * time.Minute)
	}
	_, e := l.LocalAdmin(ctx, "unlock", u.Username)
	if e != nil {
		t.Fatal(e)
	}
	if a := l.read(u.ID); a.Level != 0 || !a.LockedUntil.IsZero() {
		t.Fatal("unlock")
	}
	for i := 0; i < 10; i++ {
		_, e = l.Login(ctx, Client{IP: "127.0.0.2"}, u.Username, samplePW)
		if e != nil {
			t.Fatalf("attempt %d: %s", i, e)
		}
	}
	l.reopen(l.key, false)
	service := l.Service
	_, e = service.Login(ctx, Client{IP: "127.0.0.2"}, u.Username, samplePW)
	wantCode(t, e, "rate_limited")
	if MapError(e).RetryAfter < 1 || MapError(e).RetryAfter > 60 {
		t.Fatal("Retry-After")
	}
	l.clock.Advance(time.Minute)
	_, e = service.Login(ctx, Client{IP: "127.0.0.2"}, u.Username, samplePW)
	if e != nil {
		t.Fatal(e)
	}
	for _, lv := range []int{7, 8, 90} {
		n, _, until := failure(store.User{Failures: 4, Level: lv}, l.now())
		if n != 0 || until.Sub(l.now()) != 24*time.Hour {
			t.Fatal("ceiling")
		}
	}
}
