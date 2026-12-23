// Package inprocess adapts a synthetic OpenID Provider handler to the pinned
// clients for protocol tests. It has no socket transport and cannot contact a host.
package inprocess

import (
	"context"
	"golang.org/x/oauth2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"servox/internal/netguard"
)

const Origin = "https://identity.invalid"

type Provider struct{ Handler http.Handler }

func (p Provider) CheckURL(_ context.Context, s string) error {
	u, e := url.Parse(s)
	if e != nil || u.Scheme != "https" || u.Host != "identity.invalid" || u.User != nil {
		return netguard.ErrDenied
	}
	return nil
}
func (p Provider) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Transport: p})
}
func (p Provider) RoundTrip(r *http.Request) (*http.Response, error) {
	if e := p.CheckURL(r.Context(), r.URL.String()); e != nil {
		return nil, e
	}
	w := httptest.NewRecorder()
	p.Handler.ServeHTTP(w, r)
	return w.Result(), nil
}
