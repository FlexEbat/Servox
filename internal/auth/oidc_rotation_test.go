package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"servox/internal/secrets"
	"servox/internal/store"
	"testing"
)

func TestS3_9SealedOIDCSettingsSurviveAtomicKeyRotation(t *testing.T) {
	l := fixture(t)
	_, r := elevated(l)
	makeIDP(l)
	l.do(r, "settings.oidc.put", oidcEdit(true))
	raw, ok, e := l.db.GetSetting(t.Context(), "oidc")
	if e != nil || !ok || bytes.Contains(raw, []byte("example-provider-credential")) {
		t.Fatal("provider secret stored clear")
	}
	dir, e := os.OpenRoot(l.dir)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = dir.Close() }()
	for _, p := range []string{"main.db", "main.db-wal"} {
		data, e := dir.ReadFile(p)
		if e != nil || len(data) == 0 || bytes.Contains(data, []byte("example-provider-credential")) {
			t.Fatal("provider secret reached database file")
		}
	}
	old := l.key
	next := secrets.New(random(32))
	defer next.Wipe()
	l.reopen(old, true)
	wrap := func(p string, id int64, v string) (string, error) {
		x, e := secrets.Open(old, p, id, v)
		if e != nil {
			return "", e
		}
		defer x.Wipe()
		return secrets.Seal(next, p, id, x)
	}
	injected := errors.New("synthetic rotation interruption")
	if _, e = l.db.Rekey(t.Context(), old, next, func(p string, id int64, v string) (string, error) {
		if p == store.OIDCSecretPurpose {
			return "", injected
		}
		return wrap(p, id, v)
	}); !errors.Is(e, injected) {
		t.Fatal("missing atomic failure", e)
	}
	kept, _, e := l.db.GetSetting(t.Context(), "oidc")
	if e != nil || !bytes.Equal(kept, raw) || l.db.CheckKey(t.Context(), old) != nil {
		t.Fatal("rollback lost original configuration")
	}
	if _, e = l.db.Rekey(context.Background(), old, next, wrap); e != nil {
		t.Fatal(e)
	}
	l.reopen(next, false)
	v, _, e := l.db.GetSetting(t.Context(), "oidc")
	var st oidcState
	if e != nil || json.Unmarshal(v, &st) != nil || bytes.Equal(v, raw) {
		t.Fatal("ciphertext not rotated")
	}
	if _, e = secrets.Open(old, store.OIDCSecretPurpose, 0, st.Secret); e == nil {
		t.Fatal("old key still accepts provider credential")
	}
	p := makeIDP(l)
	x, state := p.start("", false)
	if rr, e := p.finish(x, state); e != nil || rr.Session == "" {
		t.Fatal("rotated credential unusable", e)
	}
}
