package auth

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"servox/internal/netguard"
	"servox/internal/secrets"
	"servox/internal/store"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type outbound interface {
	Context(context.Context) context.Context
	CheckURL(context.Context, string) error
}

func (s *Service) ConfigureOIDC(base string, allowPrivate bool) {
	s.guard = netguard.New(allowPrivate)
	s.redirectURI = strings.TrimSuffix(base, "/") + "/api/v1/auth/oidc/callback"
}

type providerInfo struct {
	p   *oidc.Provider
	cfg oauth2.Config
}

func (s *Service) discover(ctx context.Context, st oidcState) (providerInfo, error) {
	var out providerInfo
	if !validOIDC(st.Config) || s.guard == nil || s.redirectURI == "" {
		return out, deny(409, "oidc_invalid")
	}
	if e := s.guard.CheckURL(ctx, st.Config.Issuer); e != nil {
		return out, deny(400, "outbound_denied")
	}
	ctx = s.guard.Context(ctx)
	p, e := oidc.NewProvider(ctx, st.Config.Issuer)
	if e != nil {
		return out, oidcFailure(e)
	}
	var meta struct {
		JWKS string `json:"jwks_uri"`
	}
	if p.Claims(&meta) != nil {
		return out, deny(502, "oidc_unavailable") // servox-cov:uncovered: The pinned provider has already decoded this same jwks_uri field as a string before returning its immutable discovery bytes.
	}
	ep := p.Endpoint()
	// OAuth2 appends the generated authorization parameters, and sends the
	// token parameters in a form. Forbid collisions; retain provider-specific
	// static queries on all HTTPS endpoints, including the JWKS locator.
	for _, endpoint := range []struct{ raw, reserved string }{
		{ep.AuthURL, "response_type response_mode client_id redirect_uri scope state nonce code_challenge code_challenge_method prompt max_age request request_uri"},
		{ep.TokenURL, "grant_type code redirect_uri client_id client_secret code_verifier client_assertion client_assertion_type"},
		{meta.JWKS, ""},
	} {
		if !validEndpoint(endpoint.raw, endpoint.reserved) || s.guard.CheckURL(ctx, endpoint.raw) != nil {
			return out, deny(400, "outbound_denied")
		}
	}
	// Do not probe a second client-authentication style or follow token POST
	// redirects with the credential. The integration uses client_secret_basic.
	ep.AuthStyle = oauth2.AuthStyleInHeader
	return providerInfo{p, oauth2.Config{ClientID: st.Config.ClientID, Endpoint: ep, RedirectURL: s.redirectURI, Scopes: st.Config.Scopes}}, nil
}
func oidcFailure(e error) error {
	if errors.Is(e, netguard.ErrDenied) {
		return deny(400, "outbound_denied")
	}
	return deny(502, "oidc_unavailable")
}
func (s *Service) TestOIDC(ctx context.Context, session string, input func() (Input, error)) (Result, error) {
	var out Result
	var st oidcState
	read := func(t *store.AuthTx, a access) error {
		if e := a.requireStep(); e != nil {
			return e
		}
		var e error
		st, e = readOIDC(t)
		return e
	}
	if e := s.authorized(ctx, session, "settings.oidc.test", read); e != nil {
		return out, e
	}
	if _, e := input(); e != nil {
		return out, e
	}
	if _, e := s.discover(ctx, st); e != nil {
		return out, e
	}
	generation := st.Generation
	e := s.authorized(ctx, session, "settings.oidc.test", func(t *store.AuthTx, a access) error {
		if e := read(t, a); e != nil {
			return e
		}
		if generation != st.Generation {
			return deny(409, "conflict_state")
		}
		return s.event(t, ctx, "", "ok", 0)
	})
	if e != nil {
		return Result{}, e
	}
	out.Data = map[string]bool{"ok": true}
	return out, nil
}

type OIDCStart struct {
	URL, Cookie string `json:"-"`
}

func (OIDCStart) LogValue() slog.Value { return slog.StringValue("[redacted]") }
func (OIDCStart) String() string       { return "[redacted]" }
func (OIDCStart) GoString() string     { return "[redacted]" }

type flow struct {
	State, Nonce, Verifier, Generation, Next, Session string
	UserID, Issued, Expires                           int64
}

const oidcCookiePurpose = "auth.oidc.browser"

func (s *Service) pack(v flow) (string, error) {
	b, _ := json.Marshal(v)
	p := secrets.New(b)
	clear(b)
	defer p.Wipe()
	enc, e := secrets.Seal(s.key, oidcCookiePurpose, 0, p)
	if e != nil {
		return "", e
	}
	return base64.RawURLEncoding.EncodeToString([]byte(enc)), nil
}
func (s *Service) unpack(raw, state string) (flow, error) {
	var v flow
	if len(raw) > 6000 || len(state) != 43 {
		return v, deny(401, "invalid_credentials")
	}
	buf, e := base64.RawURLEncoding.Strict().DecodeString(raw)
	if e != nil {
		return v, deny(401, "invalid_credentials")
	}
	p, e := secrets.Open(s.key, oidcCookiePurpose, 0, string(buf))
	if e != nil {
		return v, deny(401, "invalid_credentials")
	}
	defer p.Wipe()
	now := s.now().Unix()
	if json.Unmarshal(p.Reveal(), &v) != nil || subtle.ConstantTimeCompare([]byte(state), []byte(v.State)) != 1 || v.Expires <= now || v.Issued > now || v.Expires-v.Issued != 600 {
		return v, deny(401, "invalid_credentials")
	}
	return v, nil
}
func (s *Service) BeginOIDC(ctx context.Context, c Client, raw string, step bool, next string) (OIDCStart, error) {
	var out OIDCStart
	var st oidcState
	now := s.now().UTC()
	v := flow{State: token(), Nonce: token(), Verifier: oauth2.GenerateVerifier(), Next: next, Issued: now.Unix(), Expires: now.Add(10 * time.Minute).Unix()}
	// The return location has already gone through the HTTP safeRedirect helper.
	// Cap it to leave enough room for the authenticated 4 KiB browser cookie.
	if len(v.Next) > 512 || !validReturn(v.Next) {
		v.Next = "/profile"
	}
	if step {
		if e := s.authorized(ctx, raw, "oidc.step", func(t *store.AuthTx, a access) error {
			if a.u.AuthSource != "oidc" {
				return deny(403, "forbidden")
			}
			v.UserID = a.u.ID
			v.Session = a.s.ID
			return nil
		}); e != nil {
			return out, e
		}
	}
	var limited bool
	e := s.db.AuthTransaction(ctx, func(t *store.AuthTx) error {
		var e error
		st, e = readOIDC(t)
		if e != nil {
			return e
		}
		if !st.Config.Enabled {
			return deny(404, "not_found")
		}
		if e = t.PurgeLoginAttempts(now.Truncate(time.Minute)); e != nil {
			return e
		}
		n, e := t.BumpLoginAttempt("oidc:"+clip(c.IP, 64), now)
		limited = n > 10
		return e
	})
	if e != nil {
		return out, e
	}
	if limited {
		return out, &Fault{Status: 429, Code: "rate_limited", RetryAfter: 60 - now.Second()}
	}
	p, e := s.discover(ctx, st)
	if e != nil {
		return out, e
	}
	v.Generation = st.Generation
	out.Cookie, e = s.pack(v)
	if e != nil {
		return out, e
	}
	opts := []oauth2.AuthCodeOption{oidc.Nonce(v.Nonce), oauth2.S256ChallengeOption(v.Verifier)}
	if step {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	}
	out.URL = p.cfg.AuthCodeURL(v.State, opts...)
	e = s.db.AuthTransaction(ctx, func(t *store.AuthTx) error {
		current, e := readOIDC(t)
		if e != nil {
			return e
		}
		if current.Generation != st.Generation || !current.Config.Enabled {
			return deny(409, "conflict_state")
		}
		return t.ReserveFlow(digest(v.State), v.Expires, now.Unix())
	})
	if e != nil {
		return OIDCStart{}, e
	}
	return out, nil
}
func (s *Service) verifiedID(ctx context.Context, p providerInfo, st oidcState, v flow, code string) (*oidc.IDToken, error) {
	pw, e := secrets.Open(s.key, store.OIDCSecretPurpose, 0, st.Secret)
	if e != nil {
		return nil, e
	}
	defer pw.Wipe()
	p.cfg.ClientSecret = string(pw.Reveal())
	ctx = s.guard.Context(ctx)
	tok, e := p.cfg.Exchange(ctx, code, oauth2.VerifierOption(v.Verifier))
	if e != nil {
		if errors.Is(e, netguard.ErrDenied) {
			return nil, deny(400, "outbound_denied")
		}
		return nil, deny(401, "invalid_credentials")
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || len(raw) > 256*1024 {
		return nil, deny(401, "invalid_credentials")
	}
	verifier := p.p.VerifierContext(ctx, &oidc.Config{ClientID: st.Config.ClientID, SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256, oidc.PS256}, Now: s.now})
	id, e := verifier.Verify(ctx, raw)
	if e != nil || id.Issuer != st.Config.Issuer || id.Subject == "" || len(id.Subject) > 255 || subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(v.Nonce)) != 1 {
		return nil, deny(401, "invalid_credentials")
	}
	if id.AccessTokenHash != "" && id.VerifyAccessToken(tok.AccessToken) != nil {
		return nil, deny(401, "invalid_credentials")
	}
	var ctxClaims struct {
		AuthorizedParty string `json:"azp"`
		AuthTime        int64  `json:"auth_time"`
	}
	if id.Claims(&ctxClaims) != nil || ctxClaims.AuthorizedParty != "" && ctxClaims.AuthorizedParty != st.Config.ClientID || len(id.Audience) > 1 && ctxClaims.AuthorizedParty != st.Config.ClientID {
		return nil, deny(401, "invalid_credentials")
	}
	if v.Session != "" && (ctxClaims.AuthTime < v.Issued-60 || ctxClaims.AuthTime > s.now().Unix()+30) {
		return nil, deny(403, "step_up_required")
	}
	return id, nil
}
func (s *Service) FinishOIDC(ctx context.Context, c Client, cookie, state, code string) (Result, string, error) {
	var out Result
	v, e := s.unpack(cookie, state)
	if e != nil {
		return out, "", e
	}
	if code == "" || len(code) > 4096 {
		return out, "", deny(401, "invalid_credentials")
	}
	var st oidcState
	e = s.db.AuthTransaction(ctx, func(t *store.AuthTx) error {
		var e error
		st, e = readOIDC(t)
		if e != nil {
			return e
		}
		if !st.Config.Enabled || st.Generation != v.Generation {
			return deny(401, "invalid_credentials")
		}
		ok, e := t.ConsumeFlow(digest(v.State), s.now().Unix())
		if e == nil && !ok {
			return deny(401, "invalid_credentials")
		}
		return e
	})
	if e != nil {
		return out, "", e
	}
	p, e := s.discover(ctx, st)
	if e != nil {
		return out, "", e
	}
	id, e := s.verifiedID(ctx, p, st, v, code)
	if e != nil {
		return out, "", e
	}
	return s.finishIdentity(ctx, c, st, v, id)
}

// LoginMethods exposes only choices the login page can act on, never the
// client ID, issuer, stored credential, mappings or account-specific state.
func (s *Service) LoginMethods(ctx context.Context) (local, federated bool, err error) {
	err = s.db.AuthTransaction(ctx, func(t *store.AuthTx) error {
		v, e := t.Setting("auth.local_login_enabled")
		if e != nil {
			return e
		}
		local = v == "true"
		st, e := readOIDC(t)
		if errors.Is(e, errUnknownOIDC) {
			return nil
		}
		federated = st.Config.Enabled
		return e
	})
	return
}

// Authorization endpoints are resolved by the browser only after validating their
// configured HTTPS authorities and destinations with the same outbound policy.
func validReturn(next string) bool {
	u, e := url.ParseRequestURI(next)
	return e == nil && strings.HasPrefix(next, "/") && !strings.HasPrefix(next, "//") && u.Host == ""
}
