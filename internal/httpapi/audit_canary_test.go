package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"servox/internal/audit"
	"servox/internal/auth"
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/internal/testutil"
	"strings"
	"testing"
)

func TestS3_3AuditNeverCopiesRequestSecrets(t *testing.T) {
	ctx := t.Context()
	db := testutil.Storage(t)
	key := secrets.New(bytes.Repeat([]byte{17}, 32))
	defer key.Wipe()
	svc := auth.New(db, key)
	once, e := svc.Bootstrap(ctx)
	if e != nil {
		t.Fatal(e)
	}
	h := New(Options{Auth: svc, MaxBodyBytes: 4096})
	const canary = "synthetic-ui-secret-7331"
	send := func(method, path, body string, origin bool) int {
		r := httptest.NewRequest(method, "http://fixture.invalid/api/v1/"+path, strings.NewReader(body))
		if origin {
			r.Header.Set("Origin", "http://fixture.invalid")
			r.Header.Set("X-Servox-Request", "1")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if send("POST", "setup", fmt.Sprintf("{\"token\":%q,\"username\":\"owner\",\"password\":%q}", once, canary), true) != 201 {
		t.Fatal("setup failed")
	}
	if send("POST", "auth/login", fmt.Sprintf("{\"username\":\"unknown\",\"password\":%q}", canary), true) != 401 || send("POST", "auth/login", fmt.Sprintf("{\"username\":\"owner\",\"password\":%q}", canary), true) != 200 {
		t.Fatal("unexpected auth result")
	}
	if send("POST", "tokens", "{}", false) != 403 {
		t.Fatal("origin accepted")
	}
	items, n, e := db.ListAudit(ctx, audit.Filter{}, store.Page{Limit: 50})
	if e != nil || n != 4 {
		t.Fatal(n, e)
	}
	b, e := json.Marshal(items)
	if e != nil || bytes.Contains(b, []byte(canary)) || bytes.Contains(b, []byte(once)) {
		t.Fatal("unsafe event contents")
	}
	seen := map[string]bool{}
	for _, it := range items {
		seen[it.Action+":"+it.Result] = true
	}
	for _, a := range []string{"user.setup:ok", "auth.login_failed:denied", "auth.login:ok", "token.create:denied"} {
		if !seen[a] {
			t.Fatal("missing", a)
		}
	}
}
