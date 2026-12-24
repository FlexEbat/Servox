//go:build integration

package sshx

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// This hosted integration fixture requires IPv6 loopback. It never uses an
// external address or changes host networking, and cannot pass if unavailable.
func TestInventoryHostKeyIPv6SyntheticIntegration(t *testing.T) {
	l, e := (&net.ListenConfig{}).Listen(t.Context(), "tcp6", "[::1]:0")
	if e != nil {
		t.Fatal("IPv6 loopback unavailable")
	}
	defer func() { _ = l.Close() }()
	target := netip.MustParseAddrPort(l.Addr().String())
	_, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal("fixture key")
	}
	defer clear(priv)
	key, e := ssh.NewSignerFromKey(priv)
	if e != nil {
		t.Fatal("fixture signer")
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
		_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
		c, _, _, e := ssh.NewServerConn(raw, server)
		if c != nil {
			_ = c.Close()
		}
		ended <- e != nil
	}()
	got, e := inspectOne(t.Context(), NewInspector([]netip.AddrPort{target}), target, ssh.KeyAlgoED25519)
	if e != nil || got.KeyType != ssh.KeyAlgoED25519 || got.Fingerprint != ssh.FingerprintSHA256(key.PublicKey()) {
		t.Fatal("IPv6 signed key exchange failed")
	}
	select {
	case stopped := <-ended:
		if !stopped || attempts.Load() != 0 {
			t.Fatal("inspection entered authentication")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("fixture did not close")
	}
}
