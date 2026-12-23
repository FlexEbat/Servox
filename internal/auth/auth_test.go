package auth

import (
	"context"
	"encoding/base64"
	"github.com/pquerna/otp/totp"
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/internal/store/testdb"
	"servox/internal/testutil"
	"strings"
	"testing"
	"time"
)

const samplePW = "fixture violet meadow"

type lab struct {
	*Service
	t     *testing.T
	clock *testutil.Clock
	dir   string
	fault func(string) error
}

func fixture(t *testing.T) *lab {
	t.Helper()
	dir, fault := testdb.Temp(t)
	db, e := store.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = db.Close() })
	k := secrets.New(random(32))
	t.Cleanup(k.Wipe)
	if e = db.CheckKey(t.Context(), k); e != nil {
		t.Fatal(e)
	}
	s := New(db, k)
	clock := testutil.NewClock(time.Unix(1700000010, 0))
	s.now = clock.Now
	return &lab{s, t, clock, dir, fault}
}
func (l *lab) reopen(key secrets.Secret, rotate bool) {
	l.t.Helper()
	if e := l.db.Close(); e != nil {
		l.t.Fatal(e)
	}
	db, e := store.ManagedOpen(l.dir, rotate)
	if e != nil {
		l.t.Fatal(e)
	}
	l.t.Cleanup(func() { _ = db.Close() })
	if e = db.CheckKey(l.t.Context(), key); e != nil {
		l.t.Fatal(e)
	}
	l.Service = New(db, key)
	l.now = l.clock.Now
}
func (l *lab) tx(fn func(*store.AuthTx) error) {
	l.t.Helper()
	if e := l.db.AuthTransaction(l.t.Context(), fn); e != nil {
		l.t.Fatal(e)
	}
}
func (l *lab) account(name string, r store.Role) store.User {
	l.t.Helper()
	var u store.User
	l.tx(func(t *store.AuthTx) error {
		var e error
		u, e = t.CreateUser(store.NewUser{Profile: firstProfile(name), Role: r, Hash: hashPassword(samplePW, work{512, 1, 1})}, l.now())
		return e
	})
	return u
}
func (l *lab) read(id int64) store.User {
	l.t.Helper()
	var u store.User
	l.tx(func(t *store.AuthTx) error {
		var e error
		var ok bool
		u, ok, e = t.GetUser(id)
		if !ok && e == nil {
			l.t.Fatal("missing user")
		}
		return e
	})
	return u
}
func (l *lab) session(u store.User) string {
	l.t.Helper()
	var val Result
	l.tx(func(t *store.AuthTx) error {
		p, e := policies(t)
		if e != nil {
			return e
		}
		val, e = issue(t, u, p, Client{"127.0.0.1", "fixture"}, l.now())
		return e
	})
	return val.Session
}
func (l *lab) as(raw, op string, in Input) (Result, error) {
	l.t.Helper()
	if in.Page.Limit == 0 {
		in.Page.Limit = 50
	}
	return l.Protected(l.t.Context(), raw, op, func() (Input, error) { return in, nil })
}
func (l *lab) do(raw, op string, in Input) Result {
	l.t.Helper()
	r, e := l.as(raw, op, in)
	if e != nil {
		l.t.Fatalf("%s: %v", op, e)
	}
	return r
}
func wantCode(t *testing.T, e error, code string) {
	t.Helper()
	if e == nil || MapError(e).Code != code {
		t.Fatalf("expected %s, got %v", code, e)
	}
}
func (l *lab) denied(raw, op string, in Input, c string) {
	l.t.Helper()
	_, e := l.as(raw, op, in)
	wantCode(l.t, e, c)
}
func (l *lab) otp(seed string) string {
	l.t.Helper()
	v, e := totp.GenerateCode(seed, l.now())
	if e != nil {
		l.t.Fatal(e)
	}
	return v
}
func (l *lab) enroll(u store.User) (session, seed string, codes []string) {
	l.t.Helper()
	rs := l.session(u)
	en := l.do(rs, "enroll", Input{}).Data.(Enrollment)
	if !strings.HasPrefix(en.QR, "data:image/png;base64,") {
		l.t.Fatal("no local QR")
	}
	r := l.do(rs, "enable", Input{Code: l.otp(en.Key)})
	l.denied(rs, "me", Input{}, "unauthenticated")
	return r.Session, en.Key, r.Data.(map[string][]string)["recovery_codes"]
}

func TestS2_3UnknownAndWrongAndRehash(t *testing.T) {
	l := fixture(t)
	u := l.account("someone", store.RoleViewer)
	for _, name := range []string{"unknown", "someone"} {
		_, e := l.Login(t.Context(), Client{IP: "127.0.0.1"}, name, "not the fixture")
		wantCode(t, e, "invalid_credentials")
	}
	r, e := l.Login(t.Context(), Client{IP: "127.0.0.1"}, "SoMeOnE", samplePW)
	if e != nil || r.Session == "" {
		t.Fatal(e)
	}
	after := l.read(u.ID)
	if ok, old := verifyPassword(samplePW, after.PasswordHash); !ok || old || after.Failures != 0 {
		t.Fatal("outdated PHC or failure counter retained")
	}
}

func TestS2_7SessionLifetimeAndInvalidation(t *testing.T) {
	l := fixture(t)
	u := l.account("lifetime", store.RoleOperator)
	session, _, _ := l.enroll(u)
	raw, e := base64.RawURLEncoding.DecodeString(session)
	if e != nil || len(raw) != 32 {
		t.Fatal("not 256 bits")
	}
	l.tx(func(tx *store.AuthTx) error {
		_, ok, e := tx.GetSession(session)
		if e != nil || ok {
			t.Fatal("raw credential stored")
		}
		v, ok, e := tx.GetSession(digest(session))
		if !ok || v.UserID != u.ID {
			t.Fatal("hash absent")
		}
		return e
	})
	l.do(session, "me", Input{})
	l.clock.Advance(time.Hour)
	l.denied(session, "me", Input{}, "unauthenticated")
	session = l.session(l.read(u.ID))
	for range 23 {
		l.clock.Advance(30 * time.Minute)
		l.do(session, "me", Input{})
	}
	l.clock.Advance(30 * time.Minute)
	l.denied(session, "me", Input{}, "unauthenticated")
	u = l.read(u.ID)
	first, other := l.session(u), l.session(u)
	l.do(first, "password", Input{Password: samplePW, NewPassword: "new sample password"})
	l.denied(other, "me", Input{}, "unauthenticated")
	l.do(first, "me", Input{})
	l.do(first, "logout", Input{})
	l.denied(first, "me", Input{}, "unauthenticated")
}
func TestS2_8StepUpBoundaries(t *testing.T) {
	l := fixture(t)
	u := l.account("manager", store.RoleAdmin)
	session, seed, codes := l.enroll(u)
	in := Input{Username: "viewer", Password: "new temporary sample"}
	l.denied(session, "users.create", in, "step_up_required")
	l.denied(session, "step", Input{Password: "incorrect", Code: codes[0]}, "invalid_credentials")
	l.denied(session, "step", Input{Password: samplePW, Code: "invalid"}, "totp_invalid")
	l.clock.Advance(30 * time.Second)
	l.do(session, "step", Input{Password: samplePW, Code: l.otp(seed)})
	l.clock.Advance(5*time.Minute - time.Nanosecond)
	l.do(session, "users.create", in)
	l.clock.Advance(time.Nanosecond)
	l.denied(session, "users.create", in, "step_up_required")
	l.do(session, "step", Input{Password: samplePW, Code: codes[0]})
	l.denied(session, "step", Input{Password: samplePW, Code: codes[0]}, "recovery_code_invalid")
}

func TestS2_11LocalAdmin(t *testing.T) {
	l := fixture(t)
	ctx := t.Context()
	for _, op := range []string{"unlock", "disable-2fa", "reset-password"} {
		_, e := l.LocalAdmin(ctx, op, "unknown")
		wantCode(t, e, "not_found")
	}
	_, e := l.LocalAdmin(ctx, "create", "?")
	wantCode(t, e, "username_invalid")
	r, e := l.LocalAdmin(ctx, "create", "caseowner")
	if e != nil || r.Data.(map[string]any)["temporary_password"] == "" {
		t.Fatal(e)
	}
	for _, op := range []string{"unlock", "disable-2fa", "reset-password"} {
		if _, e = l.LocalAdmin(ctx, op, "CaseOwner"); e != nil {
			t.Fatal(e)
		}
	}
	_, e = l.LocalAdmin(ctx, "create", "CaseOwner")
	wantCode(t, e, "username_taken")
	_, e = l.LocalAdmin(ctx, "other", "caseowner")
	wantCode(t, e, "not_found")
	if _, e = l.Protected(context.Background(), "", "users.list", func() (Input, error) { t.Fatal("anonymous input was decoded"); return Input{}, nil }); MapError(e).Status != 401 {
		t.Fatal(e)
	}
}
