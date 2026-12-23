package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"servox/internal/auth"
	"strings"
	"testing"
)

type browserFlow struct {
	begin func(string, bool, string) (auth.OIDCStart, error)
	end   func(string, string, string) (auth.Result, string, error)
}

func (f browserFlow) BeginOIDC(_ context.Context, _ auth.Client, raw string, step bool, next string) (auth.OIDCStart, error) {
	return f.begin(raw, step, next)
}
func (f browserFlow) FinishOIDC(_ context.Context, _ auth.Client, cookie, state, code string) (auth.Result, string, error) {
	return f.end(cookie, state, code)
}
func TestS3_9BrowserFlowKeepsRedirectsAndCookiesInTheirScopes(t *testing.T) {
	for _, secure := range []bool{false, true} {
		scheme, path := "http", "/api/v1/auth/oidc"
		if secure {
			scheme, path = "https", "/"
		}
		begin := func(cookie string, step bool, next string) (auth.OIDCStart, error) {
			if cookie != "fixture-session" || !step || next != "/profile" {
				t.Fatal("unvalidated step parameters")
			}
			return auth.OIDCStart{URL: "https://identity.invalid/authorize", Cookie: "fixture-flow"}, nil
		}
		endpoint := scheme + "://panel.invalid/api/v1/auth/oidc/"
		call := func(op, path string, s browserFlow, cookie, value string) (*httptest.ResponseRecorder, auth.Result, string, error) {
			r := httptest.NewRequest("GET", endpoint+path, nil)
			r.Header.Set("Cookie", cookieName(cookie, secure)+"="+value)
			w := httptest.NewRecorder()
			v, d, e := oidcHTTP(w, r, secure, auth.Client{}, op, s)
			if e == nil {
				deliverAuth(w, op, v, secure, d)
			}
			return w, v, d, e
		}
		w, _, _, e := call("oidc.start", "start?step_up=1&next=https%3A%2F%2Fother.invalid", browserFlow{begin: begin}, "servox_session", "fixture-session")
		if e != nil || w.Code != 303 || w.Header().Get("Location") != "https://identity.invalid/authorize" {
			t.Fatal("redirect to configured provider missing", e)
		}
		verify := func(w *httptest.ResponseRecorder, age int) {
			t.Helper()
			cs := w.Result().Cookies()
			if len(cs) < 1 {
				t.Fatal("no state cookie")
			}
			c := cs[0]
			if c.Name != cookieName("servox_oidc", secure) || c.Path != path || c.Domain != "" || c.Secure != secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.MaxAge != age {
				t.Fatal("wrong state cookie attributes")
			}
		}
		verify(w, 600)
		for _, retain := range []bool{false, true} {
			s := browserFlow{end: func(cookie, state, code string) (auth.Result, string, error) {
				if cookie != "fixture-flow" || state != "browser-state" || code != "fixture-code" {
					t.Fatal("missing callback values")
				}
				return auth.Result{Pre: "fixture-second", PreserveSession: retain}, "/settings?tab=sso", nil
			}}
			w, _, _, e = call("oidc.callback", "callback?code=fixture-code&state=browser-state", s, "servox_oidc", "fixture-flow")
			verify(w, -1)
			if e != nil || w.Code != 303 || !strings.HasPrefix(w.Header().Get("Location"), "/login/totp?next=") {
				t.Fatal("wrong second factor redirect")
			}
			foundPre, cleared := false, false
			for _, c := range w.Result().Cookies() {
				if c.Name == cookieName("servox_session", secure) {
					cleared = c.MaxAge == -1
				}
				if c.Name == cookieName("servox_pre", secure) {
					foundPre = c.SameSite == http.SameSiteStrictMode && c.HttpOnly && c.Value == "fixture-second"
				}
			}
			if cleared == retain || !foundPre {
				t.Fatal("session continuity")
			}
		}
		s := browserFlow{end: func(string, string, string) (auth.Result, string, error) {
			return auth.Result{Session: "new-fixture"}, "https://other.invalid", nil
		}}
		w, _, _, e = call("oidc.callback", "callback", s, "servox_oidc", "fixture-flow")
		if e != nil || w.Header().Get("Location") != "/profile" {
			t.Fatal("external destination not replaced")
		}
		s.end = func(string, string, string) (auth.Result, string, error) {
			return auth.Result{}, "", errors.New("fixture failure")
		}
		w, _, _, e = call("oidc.callback", "callback", s, "servox_oidc", "fixture-flow")
		if e == nil || w.Header().Get("Location") != "" {
			t.Fatal("bad callback acquired a redirect")
		}
		verify(w, -1)
		s.begin = func(string, bool, string) (auth.OIDCStart, error) { return auth.OIDCStart{}, errors.New("fixture") }
		w, _, _, e = call("oidc.start", "start", s, "servox_session", "")
		if e == nil || len(w.Result().Cookies()) != 0 {
			t.Fatal("failed begin issued state")
		}
		r := httptest.NewRequest("GET", endpoint+"start", nil)
		r.Header.Set("Authorization", "Bearer fixture")
		if _, _, e := oidcHTTP(httptest.NewRecorder(), r, secure, auth.Client{}, "oidc.start", browserFlow{}); e == nil {
			t.Fatal("bearer started browser flow")
		}
	}
}
