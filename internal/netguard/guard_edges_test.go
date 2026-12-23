package netguard

import (
	"context"
	"errors"
	"golang.org/x/oauth2"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

func TestS3_8GuardLimitsAndTransportErrors(t *testing.T) {
	g := New(false)
	if g.Context(t.Context()).Value(oauth2.HTTPClient) != g.client {
		t.Fatal("OIDC would use an unguarded client")
	}
	// net.Resolver handles a numeric literal directly, without invoking DNS.
	if ip, e := g.lookup(t.Context(), "192.0.2.3"); e != nil || len(ip) != 1 || ip[0].Unmap() != netip.MustParseAddr("192.0.2.3") {
		t.Fatal("system resolver adapter")
	}
	for _, s := range []string{"http://0x7f.0x0.0x0.0x1", "http://two..invalid", "http://-test.invalid", "http://bad_name.invalid", "http://test.invalid:99999", "http://example.invalid:", "http://[2002::1]", "http://[64:ff9b::1]", "http://%", "http://" + strings.Repeat("x", 5000), "http://" + strings.Repeat("a", 64) + ".invalid"} {
		if e := g.CheckURL(t.Context(), s); e != ErrDenied {
			t.Fatal("invalid destination allowed")
		}
	}
	for _, out := range []struct {
		list []netip.Addr
		e    error
	}{{nil, nil}, {nil, errors.New("private fixture DNS message")}, {[]netip.Addr{netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("::1")}, nil}} {
		g.lookup = func(context.Context, string) ([]netip.Addr, error) { return out.list, out.e }
		if e := g.CheckURL(t.Context(), "https://fixture.invalid"); e != ErrDenied {
			t.Fatal("mixed or unavailable address accepted")
		}
	}
	request := func(method, path string) *http.Request {
		r, e := http.NewRequestWithContext(t.Context(), method, path, nil)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	start := request("GET", "https://one.invalid")
	next := request("GET", "https://two.invalid")
	for _, header := range []string{"Authorization", "Cookie"} {
		start.Header.Set(header, "dummy")
		if redirect(next, []*http.Request{start}) != ErrDenied {
			t.Fatal("credentialed cross-authority redirect")
		}
		start.Header.Del(header)
	}
	if redirect(request("GET", "http://one.invalid"), []*http.Request{start}) != ErrDenied || redirect(next, []*http.Request{request("POST", "https://one.invalid")}) != ErrDenied {
		t.Fatal("unsafe scheme or method conversion")
	}
	next.Header.Set("Referer", "https://one.invalid")
	if e := redirect(next, nil); e != nil || next.Header.Get("Referer") != "" {
		t.Fatal("referer not cleared")
	}
	req := request("POST", "http://127.0.0.1")
	body := &closeTracked{Reader: strings.NewReader("synthetic")}
	req.Body = body
	if _, e := g.RoundTrip(req); e != ErrDenied || !body.closed {
		t.Fatal("refused body not closed")
	}
	g.dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("private fixture dial message")
	}
	if _, e := g.RoundTrip(request("GET", "http://192.0.2.6")); e != ErrDenied {
		t.Fatal("dial details exposed")
	}
}

type closeTracked struct {
	io.Reader
	closed bool
}

func (b *closeTracked) Close() error { b.closed = true; return nil }
