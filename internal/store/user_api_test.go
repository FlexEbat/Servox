package store

import (
	"errors"
	"servox/internal/secrets"
	"servox/internal/validate"
	"testing"
	"time"
)

func TestS2_10StoreUserContractAndHistory(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	now := time.Now().UTC()
	p := validate.UserInput{Username: "Owner", Locale: "ru", Theme: "system", Timezone: "UTC"}
	a, e := s.CreateUser(ctx, NewUser{Profile: p, Role: RoleAdmin})
	if e != nil {
		t.Fatal(e)
	}
	p.Username = "person_one"
	v, e := s.CreateUser(ctx, NewUser{Profile: p, Role: RoleViewer})
	if e != nil {
		t.Fatal(e)
	}
	p.Username = "personxone"
	if _, e = s.CreateUser(ctx, NewUser{Profile: p, Role: RoleViewer}); e != nil {
		t.Fatal(e)
	}
	p.Username = "!"
	if _, e = s.CreateUser(ctx, NewUser{Profile: p, Role: RoleViewer}); e == nil {
		t.Fatal("invalid username")
	}
	if u, ok, e := s.GetUserByUsername(ctx, "OWNER"); e != nil || !ok || u.ID != a.ID {
		t.Fatal(u.ID, ok, e)
	}
	if _, ok, e := s.GetUser(ctx, 99999); e != nil || ok {
		t.Fatal("missing user", e)
	}
	if n, e := s.CountActiveAdmins(ctx); e != nil || n != 1 {
		t.Fatal(n, e)
	}
	filter := "person_"
	role := RoleViewer
	disabled := false
	list, n, e := s.ListUsers(ctx, UserFilter{Username: &filter, Role: &role, Disabled: &disabled}, Page{Limit: 1})
	if e != nil || n != 1 || len(list) != 1 || list[0].ID != v.ID {
		t.Fatal(list, n, e)
	}
	if _, _, e = s.ListUsers(ctx, UserFilter{}, Page{}); e == nil {
		t.Fatal("invalid page")
	}
	if _, ok, e := s.UpdateUser(ctx, 9999, UserPatch{}); e != nil || ok {
		t.Fatal("ghost update")
	}
	bad := "bad"
	if _, _, e = s.UpdateUser(ctx, v.ID, UserPatch{Timezone: &bad}); e == nil {
		t.Fatal("invalid timezone")
	}
	role = RoleOperator
	yes := true
	display := "Owner name"
	if updated, ok, e := s.UpdateUser(ctx, v.ID, UserPatch{Role: &role, Disabled: &yes, DisplayName: &display}); e != nil || !ok || updated.Role != role || !updated.Disabled {
		t.Fatal(updated, ok, e)
	}
	if _, e = s.DeleteUser(ctx, a.ID); !errors.Is(e, ErrLastAdmin) {
		t.Fatal(e)
	}
	if _, e = s.main.Exec("INSERT INTO terminal_session(user_id,server_id,user_name,server_name,started_at,ended_at,bytes_in,bytes_out,recorded) VALUES(?,NULL,?,'fixture','','',0,0,0)", v.ID, v.Username); e != nil {
		t.Fatal(e)
	}
	if ok, e := s.DeleteUser(ctx, v.ID); e != nil || !ok {
		t.Fatal("delete", ok, e)
	}
	var preserved bool
	if e = s.main.QueryRow("SELECT user_id IS NULL AND user_name=? FROM terminal_session", v.Username).Scan(&preserved); e != nil || !preserved {
		t.Fatal("history attribution lost", e)
	}
	if ok, e := s.DeleteUser(ctx, v.ID); e != nil || ok {
		t.Fatal("ghost deletion")
	}
	if e = s.RegisterLoginFailure(ctx, a.ID, 3, 1, now); e != nil {
		t.Fatal(e)
	}
	if e = s.ResetLoginFailures(ctx, a.ID); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		step int64
		ok   bool
	}{{10, true}, {10, false}, {9, false}, {11, true}} {
		if b, e := s.SetTOTPStep(ctx, a.ID, tc.step); e != nil || b != tc.ok {
			t.Fatal(tc, b, e)
		}
	}
	if e = s.ReplaceRecoveryCodes(ctx, a.ID, []string{"test hash"}); e != nil {
		t.Fatal(e)
	}
	for _, want := range []bool{true, false} {
		if ok, e := s.ConsumeRecoveryCode(ctx, a.ID, "test hash", now); e != nil || ok != want {
			t.Fatal(ok, e)
		}
	}
	for _, n := range []int{1, 2} {
		if got, e := s.BumpLoginAttempt(ctx, "127.0.0.1", now); e != nil || got != n {
			t.Fatal(got, e)
		}
	}
	if e = s.PurgeLoginAttempts(ctx, now.Add(time.Hour)); e != nil {
		t.Fatal(e)
	}
	for _, id := range []string{"fixture-one", "fixture-two"} {
		if e = s.CreateSession(ctx, Session{ID: id, UserID: a.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)}); e != nil {
			t.Fatal(e)
		}
	}
	if e = s.TouchSession(ctx, "fixture-one", now.Add(time.Minute)); e != nil {
		t.Fatal(e)
	}
	if e = s.DeleteSessionsByUser(ctx, a.ID, "fixture-one"); e != nil {
		t.Fatal(e)
	}
	if ss, ok, e := s.GetSession(ctx, "fixture-one"); e != nil || !ok || !ss.LastSeenAt.Equal(now.Add(time.Minute)) {
		t.Fatal(ss, ok, e)
	}
	if ok, e := s.DeleteSession(ctx, "fixture-two"); e != nil || ok {
		t.Fatal("wrong session")
	}
	if e = s.PurgeExpiredSessions(ctx, now.Add(24*time.Hour)); e != nil {
		t.Fatal(e)
	}
	if _, ok, e := s.GetSession(ctx, "fixture-one"); e != nil || ok {
		t.Fatal("expiry")
	}
}
func TestS2_1DamagedKeyCheckFailsClosed(t *testing.T) {
	for _, kind := range []string{"setup_active", "setup_spent", "recovery_hmac", "password"} {
		t.Run(kind, func(t *testing.T) {
			s := newStore(t)
			ctx := t.Context()
			if kind == "password" {
				p := validate.UserInput{Username: "tester", Locale: "ru", Theme: "system", Timezone: "UTC"}
				if _, e := s.CreateUser(ctx, NewUser{Profile: p, Role: RoleAdmin, Hash: "fixture PHC"}); e != nil {
					t.Fatal(e)
				}
			} else if e := s.PutMeta(ctx, kind, "fixture protected state"); e != nil {
				t.Fatal(e)
			}
			if e := s.CheckKey(ctx, secrets.New(make([]byte, 32))); !errors.Is(e, ErrWrongKey) {
				t.Fatal(e)
			}
		})
	}
}
func TestS2_12CorruptRowsReturnNoPartialLists(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	p := validate.UserInput{Username: "reader", Locale: "ru", Theme: "system", Timezone: "UTC"}
	u, e := s.CreateUser(ctx, NewUser{Profile: p, Role: RoleViewer})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.main.Exec("UPDATE user SET locked_until='not a timestamp' WHERE id=?", u.ID); e != nil {
		t.Fatal(e)
	}
	if list, _, e := s.ListUsers(ctx, UserFilter{}, Page{Limit: 50}); e == nil || list != nil {
		t.Fatal("bad user timestamp ignored")
	}
	if _, e = s.main.Exec("INSERT INTO session VALUES('bad',?,'broken','','','','','')", u.ID); e != nil {
		t.Fatal(e)
	}
	if e = s.AuthTransaction(ctx, func(tx *AuthTx) error {
		_, e := tx.ListSessions(u.ID, "", time.Hour, 24*time.Hour, time.Now())
		return e
	}); e == nil {
		t.Fatal("bad session timestamp ignored")
	}
}
