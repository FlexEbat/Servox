package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	jose "github.com/go-jose/go-jose/v4"
	"net/http"
	"net/url"
	"servox/internal/netguard/inprocess"
	"servox/internal/store"
	"strings"
	"testing"
	"time"
)

type sampleIDP struct {
	duringDiscovery           func()
	l                         *lab
	key                       *ecdsa.PrivateKey
	nonce, challenge, subject string
	groups                    []string
	verifiedMail              bool
	domain                    string
	authTime                  int64
	exchange                  int
	editClaims                func(map[string]any)
	editToken                 func(map[string]any)
}

func makeIDP(l *lab) *sampleIDP {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		l.t.Fatal(e)
	}
	f := &sampleIDP{l: l, key: key, subject: "demo-sub", groups: []string{"staff"}, verifiedMail: true, domain: "example.invalid", authTime: l.now().Unix()}
	l.guard = inprocess.Provider{Handler: http.HandlerFunc(f.serve)}
	l.redirectURI = "https://panel.invalid/api/v1/auth/oidc/callback"
	return f
}
func (f *sampleIDP) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		if f.duringDiscovery != nil {
			f.duringDiscovery()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": inprocess.Origin, "authorization_endpoint": inprocess.Origin + "/authorize", "token_endpoint": inprocess.Origin + "/token", "jwks_uri": inprocess.Origin + "/keys", "id_token_signing_alg_values_supported": []string{"ES256"}})
	case "/keys":
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &f.key.PublicKey, KeyID: "fixture", Algorithm: "ES256", Use: "sig"}}})
	case "/token":
		f.exchange++
		if e := r.ParseForm(); e != nil {
			f.l.t.Fatal(e)
		}
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		name, pw, _ := r.BasicAuth()
		if r.PostForm.Get("code") != "synthetic-code" || f.challenge != base64.RawURLEncoding.EncodeToString(sum[:]) || name != "sample-client" || pw != "example-provider-credential" {
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: f.key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "fixture"))
		if e != nil {
			f.l.t.Fatal(e)
		}
		claims := map[string]any{"iss": inprocess.Origin, "sub": f.subject, "aud": "sample-client", "exp": f.l.now().Add(time.Hour).Unix(), "iat": f.l.now().Unix(), "auth_time": f.authTime, "nonce": f.nonce, "preferred_username": "owner", "groups": f.groups, "email": "member@" + f.domain, "email_verified": f.verifiedMail}
		if f.editClaims != nil {
			f.editClaims(claims)
		}
		data, _ := json.Marshal(claims)
		signed, e := signer.Sign(data)
		if e != nil {
			f.l.t.Fatal(e)
		}
		raw, e := signed.CompactSerialize()
		if e != nil {
			f.l.t.Fatal(e)
		}
		fields := map[string]any{"access_token": "synthetic-access", "token_type": "Bearer", "expires_in": 300, "id_token": raw}
		if f.editToken != nil {
			f.editToken(fields)
		}
		_ = json.NewEncoder(w).Encode(fields)
	default:
		http.NotFound(w, r)
	}
}
func oidcEdit(trust bool) Input {
	return attrs(map[string]any{"enabled": true, "issuer": inprocess.Origin, "client_id": "sample-client", "client_secret": "example-provider-credential", "group_roles": map[string]string{"staff": "admin", "readers": "viewer"}, "allowed_email_domains": []string{"example.invalid"}, "auto_create": true, "trust_idp_mfa": trust})
}
func (f *sampleIDP) start(raw string, step bool) (OIDCStart, string) {
	f.l.t.Helper()
	x, e := f.l.BeginOIDC(f.l.t.Context(), Client{IP: "192.0.2.31"}, raw, step, "/profile")
	if e != nil {
		f.l.t.Fatal(e)
	}
	u, e := url.Parse(x.URL)
	if e != nil {
		f.l.t.Fatal(e)
	}
	q := u.Query()
	f.nonce = q.Get("nonce")
	f.challenge = q.Get("code_challenge")
	if f.nonce == "" || f.challenge == "" || q.Get("code_challenge_method") != "S256" || q.Get("redirect_uri") != f.l.redirectURI {
		f.l.t.Fatal("incorrect authorization request")
	}
	return x, q.Get("state")
}
func (f *sampleIDP) finish(x OIDCStart, state string) (Result, error) {
	r, _, e := f.l.FinishOIDC(f.l.t.Context(), Client{IP: "192.0.2.31"}, x.Cookie, state, "synthetic-code")
	return r, e
}
func TestS3_9OIDCProviderFlowAndIdentity(t *testing.T) {
	l := fixture(t)
	local, rs := elevated(l)
	p := makeIDP(l)
	v := l.do(rs, "settings.oidc.put", oidcEdit(true)).Data.(OIDCView)
	if v.Verified || !v.HasSecret {
		t.Fatal(v)
	}
	_, e := l.TestOIDC(t.Context(), rs, func() (Input, error) { return Input{}, nil })
	if e != nil {
		t.Fatal(e)
	}
	x, state := p.start("", false)
	if _, e = p.finish(x, "wrong"); e == nil {
		t.Fatal("state not bound to browser")
	}
	r, e := p.finish(x, state)
	if e != nil || r.Session == "" {
		t.Fatal(e)
	}
	if _, e = p.finish(x, state); e == nil {
		t.Fatal("flow replayed")
	}
	me := l.do(r.Session, "me", Input{}).Data.(map[string]any)
	u := me["user"].(store.UserView)
	if u.ID == local.ID || u.AuthSource != "oidc" || u.Role != store.RoleAdmin || me["needs_enrollment"] != false || l.read(u.ID).PasswordHash != "" {
		t.Fatal("incorrect linked identity or trust")
	}
	p.groups = []string{"readers"}
	x, state = p.start("", false)
	r, e = p.finish(x, state)
	if e != nil {
		t.Fatal(e)
	}
	if l.read(u.ID).Role != store.RoleViewer {
		t.Fatal("groups not refreshed")
	}
	l.denied(r.Session, "audit.list", Input{}, "forbidden")
	p.groups = nil
	x, state = p.start("", false)
	if _, e = p.finish(x, state); e == nil {
		t.Fatal("unmapped groups accepted")
	}
	p.groups = []string{"staff"}
	p.verifiedMail = false
	x, state = p.start("", false)
	if _, e = p.finish(x, state); e == nil {
		t.Fatal("unverified email domain accepted")
	}
	p.verifiedMail = true
	p.domain = "other.invalid"
	x, state = p.start("", false)
	if _, e = p.finish(x, state); e == nil {
		t.Fatal("foreign email domain accepted")
	}
	p.domain = "example.invalid"
	x, state = p.start("", false)
	p.nonce = "different"
	if _, e = p.finish(x, state); e == nil {
		t.Fatal("nonce mismatch accepted")
	}
}
func TestS3_10LocalLockoutAndSSOStepUp(t *testing.T) {
	l := fixture(t)
	_, rs := elevated(l)
	p := makeIDP(l)
	l.do(rs, "settings.oidc.put", oidcEdit(true))
	l.denied(rs, "settings.patch", attrs(map[string]any{"auth.local_login_enabled": false}), "oidc_not_verified")
	x, state := p.start("", false)
	r, e := p.finish(x, state)
	if e != nil {
		t.Fatal(e)
	}
	l.do(rs, "settings.patch", attrs(map[string]any{"auth.local_login_enabled": false}))
	if _, e = l.Login(t.Context(), Client{IP: "192.0.2.2"}, "owner", samplePW); MapError(e).Code != "invalid_credentials" {
		t.Fatal(e)
	}
	l.denied(r.Session, "settings.patch", attrs(map[string]any{"retention.audit_days": 50}), "step_up_required")
	x, state = p.start(r.Session, true)
	if !strings.Contains(x.URL, "prompt=login") || !strings.Contains(x.URL, "max_age=0") {
		t.Fatal("reauthentication not requested")
	}
	p.authTime = l.now().Add(-time.Hour).Unix()
	if _, e = p.finish(x, state); e == nil {
		t.Fatal("old IDP auth accepted")
	}
	x, state = p.start(r.Session, true)
	p.authTime = l.now().Unix()
	if _, e = p.finish(x, state); e != nil {
		t.Fatal(e)
	}
	l.do(r.Session, "settings.patch", attrs(map[string]any{"retention.audit_days": 50}))
	if _, e = l.LocalAdmin(t.Context(), "enable-local-login", ""); e != nil {
		t.Fatal(e)
	}
	if _, e = l.Login(t.Context(), Client{IP: "192.0.2.3"}, "owner", samplePW); e != nil {
		t.Fatal(e)
	}
	l.do(rs, "settings.oidc.put", oidcEdit(false))
	x, state = p.start("", false)
	r, e = p.finish(x, state)
	if e != nil {
		t.Fatal(e)
	}
	if v := l.do(r.Session, "me", Input{}).Data.(map[string]any); v["needs_enrollment"] != true {
		t.Fatal("untrusted IdP skipped local enrollment")
	}
}
