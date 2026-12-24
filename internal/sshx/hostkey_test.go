package sshx

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func inspectOne(ctx context.Context, i *Inspector, target netip.AddrPort, kind string) (HostKey, error) {
	keys, e := i.InspectKeys(ctx, target, kind, permittedProbe)
	if e != nil {
		return HostKey{}, e
	}
	return keys[0], nil
}

func localProbeListener(t *testing.T) (net.Listener, netip.AddrPort) {
	t.Helper()
	l, e := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal("synthetic loopback listener failed")
	}
	t.Cleanup(func() { _ = l.Close() })
	return l, netip.MustParseAddrPort(l.Addr().String())
}
func TestHostKeyInspectionStopsBeforeAuthentication(t *testing.T) {
	l, target := localProbeListener(t)
	_, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal("fixture key generation")
	}
	key, e := ssh.NewSignerFromKey(priv)
	if e != nil {
		t.Fatal("fixture signer")
	}
	ec, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal("fixture EC key")
	}
	second, e := ssh.NewSignerFromKey(ec)
	if e != nil {
		t.Fatal("fixture EC signer")
	}
	var attempts atomic.Int32
	server := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
		attempts.Add(1)
		return nil, errors.New("fixture auth denied")
	}, AuthLogCallback: func(ssh.ConnMetadata, string, error) { attempts.Add(1) }}
	server.AddHostKey(second)
	server.AddHostKey(key)
	ended := make(chan bool, 1)
	go func() {
		raw, e := l.Accept()
		if e != nil {
			ended <- false
			return
		}
		defer func() { _ = raw.Close() }()
		_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
		c, _, _, e := ssh.NewServerConn(raw, server)
		if c != nil {
			_ = c.Close()
		}
		ended <- e != nil
	}()
	input := []netip.AddrPort{target}
	checker := NewInspector(input)
	input[0] = netip.MustParseAddrPort("127.0.0.1:1")
	res, e := inspectOne(t.Context(), checker, target, ssh.KeyAlgoED25519)
	if e != nil || res.KeyType != ssh.KeyAlgoED25519 || res.Fingerprint != ssh.FingerprintSHA256(key.PublicKey()) {
		t.Fatalf("host key proof did not complete: %v", e)
	}
	select {
	case stopped := <-ended:
		if !stopped || attempts.Load() != 0 {
			t.Fatal("inspection entered authentication")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handshake did not close")
	}
	if _, e = inspectOne(t.Context(), checker, target, ssh.KeyAlgoED25519); !errors.Is(e, ErrHostKeyBusy) {
		t.Fatal("cooldown not enforced")
	}
}
func TestHostKeyDeniesAndBoundsInspection(t *testing.T) {
	target := netip.MustParseAddrPort("127.0.0.1:12345")
	other := netip.MustParseAddrPort("127.0.0.1:12346")
	unsafe := netip.MustParseAddrPort("192.0.2.1:22")
	var absent *Inspector
	for _, c := range []*Inspector{absent, NewInspector(nil), NewInspector([]netip.AddrPort{other, unsafe})} {
		for _, v := range []netip.AddrPort{target, unsafe} {
			if _, e := inspectOne(t.Context(), c, v, ssh.KeyAlgoED25519); !errors.Is(e, ErrHostKeyDenied) {
				t.Fatal("unapproved endpoint accepted")
			}
		}
	}
	c := NewInspector([]netip.AddrPort{target})
	c.mu.Lock()
	if _, e := inspectOne(t.Context(), c, target, ssh.KeyAlgoED25519); !errors.Is(e, ErrHostKeyBusy) {
		t.Error("parallel inspection accepted")
	}
	c.mu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, e := inspectOne(ctx, c, target, ssh.KeyAlgoED25519); !errors.Is(e, ErrHostKeyCheck) {
		t.Error("canceled inspection not rejected")
	}
}
func TestHostKeyHandshakeFailureIsRedacted(t *testing.T) {
	l, target := localProbeListener(t)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		raw, e := l.Accept()
		if e != nil {
			return
		}
		defer func() { _ = raw.Close() }()
		_, _ = raw.Write([]byte("forbidden fixture peer text\r\n"))
	}()
	c := NewInspector([]netip.AddrPort{target})
	if got, e := inspectOne(t.Context(), c, target, ssh.KeyAlgoED25519); got != (HostKey{}) || e != ErrHostKeyCheck {
		t.Fatal("peer error was reflected")
	}
	<-ended
}
func TestHostKeyHandshakeCancellation(t *testing.T) {
	l, target := localProbeListener(t)
	accepted := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	go func() {
		raw, e := l.Accept()
		if e != nil {
			return
		}
		defer func() { _ = raw.Close() }()
		_ = raw.SetReadDeadline(time.Now().Add(time.Second))
		if _, e = bufio.NewReader(raw).ReadString('\n'); e != nil {
			return
		}
		close(accepted)
		<-release
	}()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		select {
		case <-accepted:
			cancel()
		case <-ctx.Done():
		}
	}()
	c := NewInspector([]netip.AddrPort{target})
	if got, e := inspectOne(ctx, c, target, ssh.KeyAlgoED25519); got != (HostKey{}) || e != ErrHostKeyCheck {
		t.Fatal("canceled handshake did not fail closed")
	}
}

func TestHostKeyECDSAFallback(t *testing.T) {
	l, target := localProbeListener(t)
	priv, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal("fixture EC key generation")
	}
	key, e := ssh.NewSignerFromKey(priv)
	if e != nil {
		t.Fatal("fixture EC signer")
	}
	var attempts atomic.Int32
	server := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
		attempts.Add(1)
		return nil, errors.New("fixture auth denied")
	}, AuthLogCallback: func(ssh.ConnMetadata, string, error) { attempts.Add(1) }}
	server.AddHostKey(key)
	ended := make(chan bool, 1)
	go func() {
		raw, e := l.Accept()
		if e != nil {
			ended <- false
			return
		}
		defer func() { _ = raw.Close() }()
		_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
		c, _, _, e := ssh.NewServerConn(raw, server)
		if c != nil {
			_ = c.Close()
		}
		ended <- e != nil
	}()
	result, e := inspectOne(t.Context(), NewInspector([]netip.AddrPort{target}), target, ssh.KeyAlgoECDSA256)
	if e != nil || result.KeyType != ssh.KeyAlgoECDSA256 || result.Fingerprint != ssh.FingerprintSHA256(key.PublicKey()) {
		t.Fatal("ECDSA fixture proof failed", e)
	}
	select {
	case stopped := <-ended:
		if !stopped || attempts.Load() != 0 {
			t.Fatal("inspection entered authentication")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ECDSA fixture did not close")
	}
}
