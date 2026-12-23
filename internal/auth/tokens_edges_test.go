package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"servox/internal/store"
	"servox/internal/validate"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestS3_6TokenPoliciesAndOwnership(t *testing.T) {
	l := fixture(t)
	u, r := elevated(l)
	v := l.account("reader", store.RoleViewer)
	reader, _, _ := l.enroll(v)
	for _, tc := range []struct {
		k    string
		v    any
		code string
	}{{"name", nil, "token_invalid"}, {"name", strings.Repeat("x", 65), "token_invalid"}, {"name", "a\nb", "token_invalid"}, {"role", "other", "role_invalid"}, {"role", 3, "role_invalid"}, {"ip_allowlist", []string{"not-an-address"}, "cidr_invalid"}, {"ip_allowlist", make([]string, 65), "cidr_invalid"}, {"ip_allowlist", []string{"::ffff:192.0.2.0/80"}, "cidr_invalid"}, {"ip_allowlist", false, "cidr_invalid"}, {"expires_at", nil, "token_invalid"}, {"expires_at", "yesterday", "token_invalid"}} {
		m := map[string]any{"name": "demo", "role": "viewer"}
		m[tc.k] = tc.v
		l.denied(r, "tokens.create", attrs(m), tc.code)
	}
	good := l.do(r, "tokens.create", tokenForm("private", "admin", "::ffff:192.0.2.11/120", "192.0.2.3/24")).Data.(IssuedToken)
	if len(good.Item.Allow) != 1 || good.Item.Allow[0] != "192.0.2.0/24" {
		t.Fatal("CIDR normalization")
	}
	l.denied(reader, "tokens.delete", Input{ID: fmt.Sprint(good.Item.ID)}, "not_found")
	l.denied(reader, "tokens.delete", Input{ID: "zero"}, "not_found")
	view := l.do(reader, "tokens.list", Input{Page: store.Page{Limit: 50}}).Data.(map[string]any)
	if view["total"] != 0 {
		t.Fatal("listed another owner's token")
	}
	raw := l.do(reader, "tokens.create", tokenForm("mine", "viewer")).Data.(IssuedToken)
	if l.do(r, "tokens.list", Input{Page: store.Page{Limit: 50}}).Data.(map[string]any)["total"] != 2 {
		t.Fatal("admin list")
	}
	l.do(r, "tokens.delete", Input{ID: strconv.FormatInt(raw.Item.ID, 10)})
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("fixture", "issued", good)
	if strings.Contains(logs.String()+fmt.Sprintf("%v %#v", good, good), good.Token) {
		t.Fatal("issued bearer formatted as plaintext")
	}
	if _, e := l.Bearer(t.Context(), good.Token, "not an address", "me", nil); MapError(e).Status != 401 {
		t.Fatal("invalid address allowed")
	}
	bad := errors.New("synthetic read refusal")
	if _, e := l.Bearer(t.Context(), good.Token, "192.0.2.9", "me", func() (Input, error) { return Input{}, bad }); !errors.Is(e, bad) {
		t.Fatal("failed input accepted")
	}
	// Demote the authenticated owner between authorization and dispatch; the token never elevates later.
	admin := l.read(u.ID)
	l.account("spare", store.RoleAdmin)
	read := func() (Input, error) {
		l.tx(func(tx *store.AuthTx) error {
			_, _, e := tx.UpdateUser(admin, validate.UserInput{Username: admin.Username, DisplayName: admin.DisplayName, Email: admin.Email, Locale: admin.Locale, Timezone: admin.Timezone, Theme: admin.Theme}, store.RoleViewer, false, l.now())
			return e
		})
		return Input{}, nil
	}
	if _, e := l.Bearer(t.Context(), good.Token, "192.0.2.9", "audit.verify", read); MapError(e).Status != 403 {
		t.Fatal("authorization not re-checked")
	}
	_, e := l.Bearer(t.Context(), good.Token, "192.0.2.9", "me", func() (Input, error) { return Input{}, nil })
	if e != nil {
		t.Fatal(e)
	}
	l.tx(func(tx *store.AuthTx) error {
		user := admin
		user.Role = store.RoleViewer
		_, _, e := tx.UpdateUser(user, validate.UserInput{Username: user.Username, DisplayName: user.DisplayName, Email: user.Email, Locale: user.Locale, Timezone: user.Timezone, Theme: user.Theme}, store.RoleViewer, true, l.now().Add(time.Second))
		return e
	})
	if _, e = l.Bearer(t.Context(), good.Token, "192.0.2.9", "me", nil); MapError(e).Status != 401 {
		t.Fatal("disabled account allowed")
	}
	b, _ := json.Marshal(good.Item)
	if bytes.Contains(b, []byte(good.Token)) {
		t.Fatal("list must use metadata only")
	}
}
