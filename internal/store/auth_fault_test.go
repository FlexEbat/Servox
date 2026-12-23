package store_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/argon2"
	"servox/internal/auth"
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/internal/validate"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const fwPW = "sample transaction guard"

var fwHash = sync.OnceValue(func() string {
	salt := []byte("sample-salt-1601")
	v := argon2.IDKey([]byte(fwPW), salt, 3, 65536, 2, 32)
	enc := base64.RawStdEncoding
	return "$argon2id$v=19$m=65536,t=3,p=2$" + enc.EncodeToString(salt) + "$" + enc.EncodeToString(v)
})

func hashText(v string) string { s := sha256.Sum256([]byte(v)); return hex.EncodeToString(s[:]) }

type flow struct {
	op    string
	tag   string
	wrong bool
}

func TestS2_7StorageFailureIsNotAuthenticationSuccess(t *testing.T) {
	scenarios := []flow{{"bootstrap", "empty", false}, {"setup", "empty", false}, {"setup", "spent", false}, {"login", "plain", false}, {"login", "enabled", false}, {"login", "plain", true}, {"second", "enabled", false}, {"second", "enabled", true}, {"password", "enabled", false}, {"enroll", "plain", false}, {"enable", "pending", false}, {"recovery", "enabled", false}, {"disable", "enabled", false}, {"step", "enabled", false}, {"users.list", "enabled", false}, {"sessions", "enabled", false}, {"users.create", "enabled", false}, {"users.delete", "enabled", false}, {"users.reset", "enabled", false}, {"users.patch", "enabled", false}, {"users.patch", "second-admin", false}, {"local-unlock", "enabled", false}, {"users.factor", "enabled", false}}
	fault := errors.New("synthetic single statement failure")
	for _, scenario := range scenarios {
		t.Run(scenario.op+"_"+scenario.tag+strconv.FormatBool(scenario.wrong), func(t *testing.T) {
			run := func(t *testing.T, failAt int) ([]string, error) {
				t.Helper()
				active := false
				queries := []string{}
				db := store.AuthFaultFixture(t, func(q string) error {
					if active {
						queries = append(queries, q)
						if len(queries) == failAt {
							return fault
						}
					}
					return nil
				})
				ctx := t.Context()
				key := secrets.New(make([]byte, 32))
				defer key.Wipe()
				s := auth.New(db, key)
				const seed = "JBSWY3DPEHPK3PXP"
				var user, target store.User
				const session = "synthetic session"
				const pre = "synthetic challenge"
				code, e := totp.GenerateCode(seed, time.Now())
				if e != nil {
					t.Fatal(e)
				}
				if e = db.AuthTransaction(ctx, func(tx *store.AuthTx) error {
					if scenario.tag == "empty" {
						if scenario.op == "setup" {
							return tx.SetMeta("setup_active", hashText("sample token"))
						}
						return nil
					}
					if scenario.tag == "spent" {
						if e := tx.SetMeta("setup_spent", hashText("spent other")); e != nil {
							return e
						}
					}
					p := validate.UserInput{Username: "owner", Locale: "ru", Theme: "system", Timezone: "UTC"}
					var e error
					user, e = tx.CreateUser(store.NewUser{Profile: p, Role: store.RoleAdmin, Hash: fwHash()}, time.Now())
					if e != nil {
						return e
					}
					p.Username = "target"
					targetRole := store.RoleViewer
					if scenario.tag == "second-admin" {
						targetRole = store.RoleAdmin
					}
					target, e = tx.CreateUser(store.NewUser{Profile: p, Role: targetRole, Hash: fwHash()}, time.Now())
					if e != nil {
						return e
					}
					enc := ""
					if scenario.tag == "pending" || scenario.tag == "enabled" || scenario.tag == "second-admin" {
						enc, e = secrets.Seal(key, "user.totp_secret_enc", user.ID, secrets.New([]byte(seed)))
						if e != nil {
							return e
						}
						if e = tx.SetSeed(user.ID, enc, scenario.tag != "pending", -1); e != nil {
							return e
						}
					}
					if e = tx.CreateSession(store.Session{ID: hashText(session), UserID: user.ID, CreatedAt: time.Now(), LastSeenAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), StepUpUntil: time.Now().Add(5 * time.Minute)}); e != nil {
						return e
					}
					return tx.PutPre(hashText(pre), store.PreSession{UserID: user.ID, Binding: hashText(user.PasswordHash + "|" + enc + "|admin"), Expires: time.Now().Add(5 * time.Minute).Unix()})
				}); e != nil {
					t.Fatal(e)
				}
				active = true
				in := auth.Input{ID: fmt.Sprint(target.ID), Username: "newuser", Password: fwPW, NewPassword: fwPW + "-new", Code: code, Page: store.Page{Limit: 50}}
				if scenario.op == "users.patch" {
					role := "operator"
					in.Role = &role
				}
				if scenario.wrong {
					in.Password = "incorrect sample"
					in.Code = "invalid"
				}
				switch scenario.op {
				case "local-unlock":
					_, e = s.LocalAdmin(ctx, "unlock", "owner")
				case "bootstrap":
					_, e = s.Bootstrap(ctx)
				case "setup":
					_, e = s.Setup(ctx, "sample token", "first", fwPW)
				case "login":
					_, e = s.Login(ctx, auth.Client{IP: "127.0.0.5"}, user.Username, in.Password)
				case "second":
					_, e = s.Second(ctx, auth.Client{IP: "127.0.0.5"}, pre, in.Code)
				default:
					_, e = s.Protected(ctx, session, scenario.op, func() (auth.Input, error) { return in, nil })
				}
				active = false
				return queries, e
			}
			queries, e := run(t, -1)
			if scenario.wrong || scenario.tag == "spent" {
				if e == nil || auth.MapError(e).Status >= 500 {
					t.Fatalf("expected ordinary denial, got %v", e)
				}
			} else if e != nil {
				t.Fatalf("baseline: %v", e)
			}
			for i, q := range queries {
				// A read or write failure at any authorization or state transition must
				// abort that operation with an internal error, not issue a credential.
				t.Run(fmt.Sprintf("%02d_%s", i+1, strings.Fields(q)[0]), func(t *testing.T) {
					_, got := run(t, i+1)
					if !errors.Is(got, fault) {
						t.Fatalf("statement failure not propagated in %s #%d: %v", scenario.op, i+1, got)
					}
				})
			}
		})
	}
}

func TestS2_7RetirementFailureDoesNotClaimRevocation(t *testing.T) {
	t.Run("BUG-28: failed removal is not reported as durable expiry or a clean listing", func(t *testing.T) {
		fault := errors.New("synthetic retirement refusal")
		fail := false
		db := store.AuthFaultFixture(t, func(q string) error {
			if fail && strings.HasPrefix(q, "DELETE FROM session WHERE id=") {
				return fault
			}
			return nil
		})
		key := secrets.New(make([]byte, 32))
		defer key.Wipe()
		s := auth.New(db, key)
		now := time.Now()
		const old = "retirement fixture old"
		const live = "retirement fixture live"
		var u store.User
		pr := validate.UserInput{Username: "retire", Locale: "ru", Theme: "system", Timezone: "UTC"}
		e := db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
			var e error
			u, e = tx.CreateUser(store.NewUser{Profile: pr, Role: store.RoleViewer}, now)
			if e != nil {
				return e
			}
			if e = tx.SetSeed(u.ID, "fixture-unused", true, 0); e != nil {
				return e
			}
			for _, v := range []struct {
				id    string
				start time.Time
			}{{old, now.Add(-80 * time.Hour)}, {live, now}} {
				if e = tx.CreateSession(store.Session{ID: hashText(v.id), UserID: u.ID, CreatedAt: v.start, LastSeenAt: v.start, ExpiresAt: now.Add(time.Hour)}); e != nil {
					return e
				}
			}
			return nil
		})
		if e != nil {
			t.Fatal(e)
		}
		input := func() (auth.Input, error) { return auth.Input{Page: store.Page{Limit: 50}}, nil }
		fail = true
		for _, v := range []struct{ raw, op string }{{old, "me"}, {live, "sessions"}} {
			if _, e := s.Protected(t.Context(), v.raw, v.op, input); !errors.Is(e, fault) {
				t.Fatal("failed deletion did not abort", v.op, e)
			}
			if _, ok, e := db.GetSession(t.Context(), hashText(old)); e != nil || !ok {
				t.Fatal("failed retirement lost row")
			}
		}
		fail = false
		if _, e = s.Protected(t.Context(), old, "me", input); e == nil || auth.MapError(e).Status != 401 {
			t.Fatal("durable expiry not rejected")
		}
		if e = db.AuthTransaction(t.Context(), func(tx *store.AuthTx) error {
			if _, _, e := tx.UpdateUser(u, pr, store.RoleViewer, true, now); e != nil {
				return e
			}
			return tx.CreateSession(store.Session{ID: hashText(live), UserID: u.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)})
		}); e != nil {
			t.Fatal(e)
		}
		if _, e := s.Protected(t.Context(), live, "me", input); e == nil || auth.MapError(e).Status != 401 {
			t.Fatal("disabled account returned a session")
		}
	})
}
