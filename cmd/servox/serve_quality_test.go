package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// startupNotice lets the test request a graceful shutdown only after bind succeeded.
type startupNotice struct {
	once  sync.Once
	ready chan struct{}
	lines bytes.Buffer
}

func (n *startupNotice) Write(p []byte) (int, error) {
	count, e := n.lines.Write(p)
	if strings.Contains(string(p), "server listening") {
		n.once.Do(func() { close(n.ready) })
	}
	return count, e
}
func loopListener(t *testing.T) net.Listener {
	t.Helper()
	var lc net.ListenConfig
	l, e := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	return l
}
func TestServeLifecycle(t *testing.T) {
	for _, format := range []string{"json", "text"} {
		t.Run(format, func(t *testing.T) {
			l := loopListener(t)
			addr := l.Addr().String()
			if e := l.Close(); e != nil {
				t.Fatal(e)
			}
			dir := t.TempDir()
			env := map[string]string{"SERVOX_MASTER_KEY_FILE": temporaryMaster(t), "SERVOX_DATA_DIR": filepath.Join(dir, "state"), "SERVOX_LISTEN": addr, "SERVOX_LOG_FORMAT": format}
			if format == "text" {
				fixture := httptest.NewTLSServer(http.NotFoundHandler())
				defer fixture.Close()
				pair := fixture.TLS.Certificates[0]
				encoded, e := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
				if e != nil {
					t.Fatal(e)
				}
				for _, f := range []struct {
					name, kind string
					data       []byte
				}{{"SERVOX_TLS_CERT", "CERTIFICATE", pair.Certificate[0]}, {"SERVOX_TLS_KEY", "PRIVATE KEY", encoded}} {
					dest := filepath.Join(dir, f.name+".pem")
					if e := os.WriteFile(dest, pem.EncodeToMemory(&pem.Block{Type: f.kind, Bytes: f.data}), 0600); e != nil {
						t.Fatal(e)
					}
					env[f.name] = dest
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			out := &startupNotice{ready: make(chan struct{})}
			var errs bytes.Buffer
			done := make(chan int, 1)
			go func() { done <- run(ctx, []string{"serve"}, func(k string) string { return env[k] }, out, &errs) }()
			select {
			case <-out.ready:
				cancel()
			case rc := <-done:
				t.Fatalf("before ready: code=%d %s", rc, errs.String())
			case <-ctx.Done():
				t.Fatal("server did not start")
			}
			if code := <-done; code != 0 || errs.Len() != 0 || !strings.Contains(out.lines.String(), "server stopped") {
				t.Fatalf("code=%d %s, %s", code, errs.String(), out.lines.String())
			}
		})
	}
}
func TestServeResourceFailures(t *testing.T) {
	busy := loopListener(t)
	defer func() { _ = busy.Close() }()
	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{"listener", map[string]string{"SERVOX_LISTEN": busy.Addr().String()}, "address"},
		{"storage", map[string]string{"SERVOX_DATA_DIR": filepath.Join(t.TempDir(), "file")}, ""},
		{"cert", map[string]string{"SERVOX_TLS_CERT": "absent.crt", "SERVOX_TLS_KEY": "absent.key"}, "unable to load TLS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "storage" {
				if e := os.WriteFile(tc.env["SERVOX_DATA_DIR"], []byte("occupied"), 0600); e != nil {
					t.Fatal(e)
				}
			} else {
				tc.env["SERVOX_DATA_DIR"] = filepath.Join(t.TempDir(), "state")
			}
			tc.env["SERVOX_MASTER_KEY_FILE"] = temporaryMaster(t)
			var errs bytes.Buffer
			if code := run(t.Context(), []string{"serve"}, func(k string) string { return tc.env[k] }, io.Discard, &errs); code != 1 || errs.Len() == 0 || !strings.Contains(errs.String(), tc.want) {
				t.Fatalf("got %d %q", code, errs.String())
			}
		})
	}
}
