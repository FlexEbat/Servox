package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/coreos/go-oidc/v3/oidc"
	"log/slog"
	"net/http"
	"servox/internal/netguard"
	"servox/internal/netguard/inprocess"
	"servox/internal/secrets"
	"servox/internal/store"
	"strings"
	"testing"
)

type rejectURL struct{ inprocess.Provider }

func (rejectURL) CheckURL(context.Context, string) error { return netguard.ErrDenied }
func (p *sampleIDP) prepared(raw string, step bool) (oidcState, flow, providerInfo) {
	l := p.l
	l.t.Helper()
	ctx := l.t.Context()
	x, state := p.start(raw, step)
	v, e := l.unpack(x.Cookie, state)
	if e != nil {
		l.t.Fatal(e)
	}
	var st oidcState
	l.tx(func(tx *store.AuthTx) error {
		claimed, e := tx.ClaimFlow(digest(v.State), l.now().Unix())
		if e != nil || !claimed {
			l.t.Fatal("fixture OIDC claim", e)
		}
		st, e = readOIDC(tx)
		return e
	})
	peer, e := l.discover(ctx, st)
	if e != nil {
		l.t.Fatal(e)
	}
	return st, v, peer
}
func TestS3_9ProviderDiscoveryAndCredentialBoundaries(t *testing.T) {
	l := fixture(t)
	_, r := elevated(l)
	p := makeIDP(l)
	l.do(r, "settings.oidc.put", oidcEdit(true))
	ctx := t.Context()
	st, v, peer := p.prepared("", false)
	guard := l.guard
	read := func() (Input, error) { return Input{}, nil }
	want := func(e error, c string) { t.Helper(); wantCode(t, e, c) }
	l.guard = nil
	_, e := l.discover(ctx, st)
	want(e, "oidc_invalid")
	l.guard = rejectURL{}
	_, e = l.discover(ctx, st)
	want(e, "outbound_denied")
	want(oidcFailure(netguard.ErrDenied), "outbound_denied")
	l.guard = guard
	wrapper := func(f http.HandlerFunc) { l.guard = inprocess.Provider{Handler: f} }
	wrapper(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) })
	_, e = l.discover(ctx, st)
	want(e, "oidc_unavailable")
	wrapper(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": inprocess.Origin, "jwks_uri": inprocess.Origin + "/keys", "token_endpoint": inprocess.Origin + "/token", "authorization_endpoint": "https://elsewhere.invalid/authorize"})
	})
	_, e = l.discover(ctx, st)
	want(e, "outbound_denied")
	l.guard = guard
	x := OIDCStart{}
	x.Cookie, e = l.pack(v)
	state := v.State
	if e != nil {
		t.Fatal(e)
	}
	if id, e := l.verifiedID(ctx, peer, st, v, "synthetic-code"); e != nil || id.Subject != p.subject {
		t.Fatal("valid signed control failed", e)
	}
	for _, cookie := range []string{"%", "YQ", strings.Repeat("x", 7000)} {
		if _, e = l.unpack(cookie, state); e == nil {
			t.Fatal("unreadable cookie accepted")
		}
	}
	if _, _, e = l.FinishOIDC(ctx, Client{}, x.Cookie, state, ""); e == nil {
		t.Fatal("no code accepted")
	}
	for _, tc := range []struct {
		k string
		v any
	}{{"aud", "wrong-client"}, {"sub", ""}, {"azp", "other-client"}, {"aud", []string{"sample-client", "other-client"}}, {"auth_time", "not-a-number"}, {"at_hash", "invalid-fixture-binding"}} {
		p.editClaims = func(m map[string]any) { m[tc.k] = tc.v }
		_, e = l.verifiedID(ctx, peer, st, v, "synthetic-code")
		want(e, "invalid_credentials")
	}
	p.editClaims = nil
	p.editToken = func(m map[string]any) { delete(m, "id_token") }
	_, e = l.verifiedID(ctx, peer, st, v, "synthetic-code")
	want(e, "invalid_credentials")
	p.editToken = nil
	_, e = l.verifiedID(ctx, peer, st, v, "other-code")
	want(e, "invalid_credentials")
	unapproved := peer
	unapproved.cfg.Endpoint.TokenURL = "https://elsewhere.invalid/exchange"
	_, e = l.verifiedID(ctx, unapproved, st, v, "synthetic-code")
	want(e, "outbound_denied")
	broken := st
	broken.Secret = "invalid fixture ciphertext"
	if _, e = l.verifiedID(ctx, peer, broken, v, "synthetic-code"); e == nil {
		t.Fatal("unreadable issuer credential used")
	}
	old := l.key
	l.key = secrets.New([]byte{1})
	if _, e = l.pack(v); e == nil {
		t.Fatal("invalid key accepted")
	}
	_, e = l.BeginOIDC(ctx, Client{IP: "192.0.2.77"}, "", false, "/settings")
	if e == nil {
		t.Fatal("could not secure browser state")
	}
	l.key = old
	_, e = l.TestOIDC(ctx, r, func() (Input, error) { return Input{}, errors.New("fixture body refused") })
	if e == nil {
		t.Fatal("invalid test input accepted")
	}
	wrapper(func(w http.ResponseWriter, req *http.Request) {
		l.do(r, "settings.oidc.put", oidcEdit(true))
		p.serve(w, req)
	})
	_, e = l.TestOIDC(ctx, r, read)
	want(e, "conflict_state")
	_, e = l.BeginOIDC(ctx, Client{IP: "192.0.2.4"}, "", false, "/settings")
	want(e, "conflict_state")
	l.guard = guard
	if _, _, e = l.FinishOIDC(ctx, Client{}, x.Cookie, state, "synthetic-code"); MapError(e).Code != "invalid_credentials" {
		t.Fatal("old config accepted", e)
	}
	wrapper(func(w http.ResponseWriter, req *http.Request) { http.NotFound(w, req) })
	_, e = l.BeginOIDC(ctx, Client{IP: "192.0.2.5"}, "", false, "/profile")
	want(e, "oidc_unavailable")
	_, e = l.TestOIDC(ctx, r, read)
	want(e, "oidc_unavailable")
	l.guard = guard
	x, state = p.start("", false)
	wrapper(func(w http.ResponseWriter, req *http.Request) { http.NotFound(w, req) })
	_, _, e = l.FinishOIDC(ctx, Client{}, x.Cookie, state, "synthetic-code")
	want(e, "oidc_unavailable")
	l.guard = guard
	p.editClaims = func(m map[string]any) { m["preferred_username"] = 1 }
	x, state = p.start("", false)
	_, e = p.finish(x, state)
	want(e, "forbidden")
	p.editClaims = func(m map[string]any) { m["groups"] = true }
	x, state = p.start("", false)
	_, e = p.finish(x, state)
	want(e, "forbidden")
	p.editClaims = func(m map[string]any) { m["email"] = "not an address" }
	x, state = p.start("", false)
	_, e = p.finish(x, state)
	want(e, "forbidden")
	if _, ok := mapped(&oidc.IDToken{}, st.Config); ok {
		t.Fatal("missing claims accepted")
	}
	p.editClaims = nil
	for _, pair := range []string{"%%", "bad:port"} {
		if validIssuer(pair) {
			t.Fatal("malformed issuer accepted")
		}
	}

}

func TestS3_3BrowserStartIsNotAStructuredLogPayload(t *testing.T) {
	v := OIDCStart{URL: "https://identity.invalid/authorize?state=synthetic-browser-state", Cookie: "synthetic-browser-state"}
	var plain bytes.Buffer
	slog.New(slog.NewJSONHandler(&plain, nil)).Info("fixture", "browser", v)
	b, e := json.Marshal(v)
	if e != nil || string(b) != "{}" || strings.Contains(plain.String()+fmt.Sprintf("%v %#v", v, v), v.Cookie) {
		t.Fatal("OIDC browser state escaped a standard formatter")
	}
}
