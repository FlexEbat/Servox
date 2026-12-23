package httpapi

import (
	"context"
	"net/http"
	"net/url"
	"servox/internal/auth"
)

type browserOIDC interface {
	BeginOIDC(context.Context, auth.Client, string, bool, string) (auth.OIDCStart, error)
	FinishOIDC(context.Context, auth.Client, string, string, string) (auth.Result, string, error)
}

func oidcHTTP(w http.ResponseWriter, r *http.Request, secure bool, client auth.Client, op string, s browserOIDC) (auth.Result, string, error) {
	ctx := r.Context()
	var result auth.Result
	var e error
	destination := ""
	if r.Header.Get("Authorization") != "" {
		e = &auth.Fault{Status: 403, Code: "forbidden"}
		return result, destination, e
	}
	q := r.URL.Query()
	if op == "oidc.start" {
		var f auth.OIDCStart
		f, e = s.BeginOIDC(ctx, client, readCookie(r, "servox_session", secure), q.Get("step_up") == "1", safeRedirect(q.Get("next"), "/profile"))
		if e == nil {
			accessCookie(w, "servox_oidc", f.Cookie, secure, false)
			destination = f.URL
		}
	} else {
		var next string
		result, next, e = s.FinishOIDC(ctx, client, readCookie(r, "servox_oidc", secure), q.Get("state"), q.Get("code"))
		accessCookie(w, "servox_oidc", "", secure, true)
		if e == nil {
			destination = safeRedirect(next, "/profile")
			if result.Pre != "" {
				destination = "/login/totp?next=" + url.QueryEscape(destination)
			}
		}
	}

	return result, destination, e
}
