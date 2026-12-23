// Package netguard owns all outbound HTTP. Its production transport has no proxy,
// bypass knob, redirect exception or public method accepting an unchecked dialer.
package netguard

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

var ErrDenied = errors.New("outbound_denied")

const maximumBody = 2 << 20

type Guard struct {
	private bool
	lookup  func(context.Context, string) ([]netip.Addr, error)
	dial    func(context.Context, string, string) (net.Conn, error)
	client  *http.Client
}

func New(allowPrivate bool) *Guard {
	g := &Guard{private: allowPrivate, lookup: func(c context.Context, h string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(c, "ip", h)
	}, dial: (&net.Dialer{Timeout: 10 * time.Second}).DialContext}
	g.client = &http.Client{Transport: g, Timeout: 10 * time.Second, CheckRedirect: redirect}
	return g
}

// Context supplies the same guarded client to OAuth2 and go-oidc. Both pinned
// libraries consume oauth2.HTTPClient; never fall back to their default client.
func (g *Guard) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, oauth2.HTTPClient, g.client)
}
func redirect(req *http.Request, via []*http.Request) error {
	if len(via) > 3 {
		return ErrDenied
	}
	if len(via) > 0 {
		old := via[len(via)-1]
		if old.Method != "GET" && old.Method != "HEAD" {
			return ErrDenied
		}
		if (old.Header.Get("Authorization") != "" || old.Header.Get("Cookie") != "") && (old.URL.Scheme != req.URL.Scheme || !strings.EqualFold(old.URL.Host, req.URL.Host)) {
			return ErrDenied
		}
		if old.URL.Scheme == "https" && req.URL.Scheme != "https" {
			return ErrDenied
		}
	}
	req.Header.Del("Referer")
	return nil
}

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"), netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("100::/64"), netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("2002::/16"),
}

func (g *Guard) permitted(input netip.Addr) bool {
	a := input.Unmap()
	if a.Zone() != "" || !a.IsGlobalUnicast() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsPrivate() && !g.private {
		return false
	}
	for _, p := range reserved {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
func numericLabel(s string) bool {
	if strings.HasPrefix(s, "0x") {
		s = strings.TrimPrefix(s, "0x")
		return s != "" && strings.Trim(s, "0123456789abcdef") == ""
	}
	return s != "" && strings.Trim(s, "0123456789") == ""
}
func (g *Guard) validName(name string) bool {
	if len(name) > 253 || name == "localhost" || strings.HasSuffix(name, ".localhost") || !g.private && strings.HasSuffix(name, ".internal") {
		return false
	}
	parts := strings.Split(name, ".")
	if len(parts) < 2 {
		return false
	}
	number := true
	for _, part := range parts {
		if part == "" || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, c := range part {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
		number = number && numericLabel(part)
	}
	return !number
}
func (g *Guard) target(ctx context.Context, u *url.URL) (string, error) {
	if u == nil || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || strings.HasSuffix(u.Host, ":") {
		return "", ErrDenied
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	n, e := strconv.ParseUint(port, 10, 16)
	if e != nil || n == 0 {
		return "", ErrDenied
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	var list []netip.Addr
	if a, e := netip.ParseAddr(host); e == nil {
		list = []netip.Addr{a}
	} else {
		if !g.validName(host) {
			return "", ErrDenied
		}
		list, e = g.lookup(ctx, host)
		if e != nil {
			return "", ErrDenied
		}
	}
	if len(list) == 0 {
		return "", ErrDenied
	}
	for _, a := range list {
		if !g.permitted(a) {
			return "", ErrDenied
		}
	}
	return net.JoinHostPort(list[0].Unmap().String(), strconv.FormatUint(n, 10)), nil
}
func (g *Guard) CheckURL(ctx context.Context, raw string) error {
	if len(raw) > 4096 {
		return ErrDenied
	}
	u, e := url.Parse(raw)
	if e != nil {
		return ErrDenied
	}
	c, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	_, e = g.target(c, u)
	return e
}
func (g *Guard) RoundTrip(req *http.Request) (*http.Response, error) {
	peer, e := g.target(req.Context(), req.URL)
	if e != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, ErrDenied
	}
	tr := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 65536, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return g.dial(ctx, "tcp", peer) }}
	safe := req.Clone(req.Context())
	safe.Host = safe.URL.Host
	resp, e := tr.RoundTrip(safe)
	if e != nil {
		return nil, ErrDenied
	}
	defer func() { _ = resp.Body.Close() }() // closed before the buffered body is returned below
	body, e := io.ReadAll(io.LimitReader(resp.Body, maximumBody+1))
	if e != nil || len(body) > maximumBody {
		return nil, ErrDenied
	}
	copy := *resp
	copy.Body = io.NopCloser(bytes.NewReader(body))
	return &copy, nil
}
