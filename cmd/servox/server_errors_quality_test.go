package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type localListener struct {
	closeOnce sync.Once
	once      net.Conn
	err       error
	closed    chan struct{}
}

func (l *localListener) Accept() (net.Conn, error) {
	if l.err != nil {
		return nil, l.err
	}
	if c := l.once; c != nil {
		l.once = nil
		return c, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}
func (l *localListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}
func (*localListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func TestServeReportsALocalListenerFailure(t *testing.T) {
	l := &localListener{err: errors.New("fixture listener ended"), closed: make(chan struct{})}
	var w bytes.Buffer
	rc := serveUntilStopped(t.Context(), &http.Server{ReadHeaderTimeout: time.Second}, l, time.Second, slog.Default(), &w)
	if rc != 1 || !strings.Contains(w.String(), "fixture listener ended") {
		t.Fatalf("rc=%d %s", rc, w.String())
	}
}
func TestServeClosesWhenALocalHandlerCannotFinish(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	l := &localListener{once: server, closed: make(chan struct{})}
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var out bytes.Buffer
	done := make(chan int, 1)
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { close(entered); <-release })}
	go func() { done <- serveUntilStopped(ctx, srv, l, 10*time.Millisecond, slog.Default(), &out) }()
	if e := client.SetDeadline(time.Now().Add(2 * time.Second)); e != nil {
		t.Fatal(e)
	}
	if _, e := io.WriteString(client, "GET / HTTP/1.1\r\nHost: local\r\n\r\n"); e != nil {
		t.Fatal(e)
	}
	select {
	case <-entered:
		cancel()
	case <-ctx.Done():
		t.Fatal("handler did not start")
	}
	select {
	case rc := <-done:
		if rc != 1 || !strings.Contains(out.String(), "shutdown timed out") {
			t.Fatal(rc, out.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown hung")
	}
}
