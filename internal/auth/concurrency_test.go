package auth

import (
	"fmt"
	"servox/internal/store"
	"sync"
	"testing"
	"time"
)

func TestS2_5ConcurrentSecondStageUsesAStepOnce(t *testing.T) {
	l := fixture(t)
	u := l.account("parallel", store.RoleViewer)
	_, seed, _ := l.enroll(u)
	ctx := t.Context()
	var pre []string
	for range 2 {
		r, e := l.Login(ctx, Client{IP: "127.0.0.1"}, u.Username, samplePW)
		if e != nil {
			t.Fatal(e)
		}
		pre = append(pre, r.Pre)
	}
	l.clock.Advance(30 * time.Second)
	code := l.otp(seed)
	var wg sync.WaitGroup
	accept := make(chan bool, 2)
	for _, p := range pre {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := l.Second(ctx, Client{}, p, code)
			if e != nil && MapError(e).Code != "totp_invalid" {
				t.Error(e)
			}
			accept <- e == nil && r.Session != ""
		}()
	}
	wg.Wait()
	close(accept)
	n := 0
	for v := range accept {
		if v {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("concurrent grants: %d", n)
	}
}
func TestS2_10ConcurrentLastAdmin(t *testing.T) {
	l := fixture(t)
	a, b := l.account("first", store.RoleAdmin), l.account("second", store.RoleAdmin)
	sa, _, ca := l.enroll(a)
	sb, _, cb := l.enroll(b)
	l.do(sa, "step", Input{Password: samplePW, Code: ca[0]})
	l.do(sb, "step", Input{Password: samplePW, Code: cb[0]})
	out := make(chan error, 2)
	role := "viewer"
	for _, v := range []struct {
		raw string
		id  int64
	}{{sa, a.ID}, {sb, b.ID}} {
		go func() { _, e := l.as(v.raw, "users.patch", Input{ID: fmt.Sprint(v.id), Role: &role}); out <- e }()
	}
	a1, a2 := <-out, <-out
	if (a1 == nil) == (a2 == nil) {
		t.Fatalf("demotions: %v %v", a1, a2)
	}
	for _, e := range []error{a1, a2} {
		if e != nil {
			wantCode(t, e, "last_admin")
		}
	}
	if n, e := l.db.CountActiveAdmins(t.Context()); e != nil || n != 1 {
		t.Fatal(n, e)
	}
}
