package netguard

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// All resolver and connection results below are synthetic. No network interface
// or name service is used; net.Pipe simply connects two in-memory buffers.
func wire(t *testing.T, g *Guard, answer func(*http.Request) string, calls *[]string) {
	t.Helper()
	g.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		*calls = append(*calls, addr)
		a, b := net.Pipe()
		go func() {
			defer func() { _ = b.Close() }()
			r, e := http.ReadRequest(bufio.NewReader(b))
			if e == nil {
				_, _ = io.WriteString(b, answer(r))
				_ = r.Body.Close()
			}
		}()
		return a, nil
	}
}
func TestS3_8OnlyVerifiedAddressesLeaveTheGuard(t *testing.T) {
	for _, raw := range []string{"http://127.0.0.1", "http://[::1]", "http://169.254.169.254", "http://10.0.0.1", "http://[::ffff:127.0.0.1]", "http://2130706433", "http://0177.0.0.1", "http://foo.internal", "http://localhost.", "http://name:0", "file:///etc/data", "https://user@example.invalid"} {
		g := New(false)
		calls := 0
		g.lookup = func(context.Context, string) ([]netip.Addr, error) {
			calls++
			return nil, errors.New("unexpected lookup")
		}
		g.dial = func(context.Context, string, string) (net.Conn, error) { t.Fatal("unexpected dial"); return nil, nil }
		if e := g.CheckURL(t.Context(), raw); !errors.Is(e, ErrDenied) || calls != 0 {
			t.Errorf("%s: %v, %d", raw, e, calls)
		}
	}
	for _, raw := range []string{"http://10.0.0.1", "https://example.internal"} {
		g := New(true)
		g.lookup = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
		}
		if e := g.CheckURL(t.Context(), raw); e != nil {
			t.Fatal(e)
		}
	}
	g := New(false)
	lookups := 0
	g.lookup = func(context.Context, string) ([]netip.Addr, error) {
		lookups++
		if lookups > 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.11")}, nil
	}
	var calls []string
	wire(t, g, func(r *http.Request) string {
		if r.Host != "public.example" {
			t.Error("original authority lost")
		}
		return "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nyes"
	}, &calls)
	r, e := g.client.Get("http://public.example")
	if e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if e != nil || string(b) != "yes" || lookups != 1 || strings.Join(calls, ",") != "192.0.2.11:80" {
		t.Fatal(string(b), e, lookups, calls)
	}
}
func TestS3_8BoundedRedirectsAndResponses(t *testing.T) {
	for _, limit := range []int{0, 3, 4, 9} {
		g := New(false)
		if g.client.Timeout != 10*time.Second {
			t.Fatal("unexpected timeout")
		}
		g.lookup = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.12")}, nil
		}
		var calls []string
		wire(t, g, func(_ *http.Request) string {
			if limit == 9 {
				return "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/blocked\r\nContent-Length: 0\r\n\r\n"
			}
			if len(calls) <= limit {
				return fmt.Sprintf("HTTP/1.1 302 Found\r\nLocation: /next%d\r\nContent-Length: 0\r\n\r\n", len(calls))
			}
			return "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
		}, &calls)
		r, e := g.client.Get("http://public.example/start")
		if r != nil {
			_ = r.Body.Close()
		}
		if (limit <= 3) != (e == nil) {
			t.Fatal(limit, e)
		}
		if limit == 9 && len(calls) != 1 || limit == 4 && len(calls) != 4 {
			t.Fatal(limit, calls)
		}
	}
	g := New(false)
	var c []string
	wire(t, g, func(*http.Request) string {
		return "HTTP/1.1 200 OK\r\nContent-Length: 2097153\r\n\r\n" + strings.Repeat("x", 2097153)
	}, &c)
	if r, e := g.client.Get("http://192.0.2.15/"); e == nil {
		_ = r.Body.Close()
		t.Fatal("unbounded body")
	}
}
