package sshx

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func permittedProbe(context.Context) error { return nil }

func TestS4_2SignedHostKeyList(t *testing.T) {
	l, target := localProbeListener(t)
	_, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal("fixture key")
	}
	defer clear(priv)
	ed, e := ssh.NewSignerFromKey(priv)
	if e != nil {
		t.Fatal("fixture signer")
	}
	ecPriv, e := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if e != nil {
		t.Fatal("fixture key")
	}
	ec, e := ssh.NewSignerFromKey(ecPriv)
	if e != nil {
		t.Fatal("fixture signer")
	}
	var auth, connections atomic.Int32
	server := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
		auth.Add(1)
		return nil, errors.New("fixture auth denied")
	}, AuthLogCallback: func(ssh.ConnMetadata, string, error) { auth.Add(1) }}
	server.AddHostKey(ec)
	server.AddHostKey(ed)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for n := 0; n < 5; n++ {
			raw, e := l.Accept()
			if e != nil {
				return
			}
			connections.Add(1)
			_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
			conn, _, _, _ := ssh.NewServerConn(raw, server)
			if conn != nil {
				_ = conn.Close()
			}
			_ = raw.Close()
		}
	}()
	calls := 0
	check := NewInspector([]netip.AddrPort{target})
	got, e := check.InspectKeys(t.Context(), target, "", func(ctx context.Context) error {
		calls++
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 10*time.Second {
			t.Fatal("unbounded proof")
		}
		return nil
	})
	if e != nil || len(got) != 2 || got[0] != (HostKey{Fingerprint: ssh.FingerprintSHA256(ed.PublicKey()), KeyType: ed.PublicKey().Type()}) || got[1] != (HostKey{Fingerprint: ssh.FingerprintSHA256(ec.PublicKey()), KeyType: ec.PublicKey().Type()}) {
		t.Fatalf("complete signed list missing: %v", e)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("fixture did not stop")
	}
	if calls != 5 || connections.Load() != 5 || auth.Load() != 0 {
		t.Fatal("unexpected proof count or authentication")
	}
	if _, e = check.InspectKeys(t.Context(), target, "", permittedProbe); e != ErrHostKeyBusy {
		t.Fatal("cooldown not shared")
	}
}

func TestHostKeyListAbortsWithoutPartialProof(t *testing.T) {
	for _, mode := range []string{"later transport failure", "before next dial", "cancel after first", "exact absent", "unsupported type", "missing authorization callback"} {
		t.Run(mode, func(t *testing.T) {
			l, target := localProbeListener(t)
			_, priv, e := ed25519.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal("fixture key")
			}
			defer clear(priv)
			key, e := ssh.NewSignerFromKey(priv)
			if e != nil {
				t.Fatal("fixture signer")
			}
			var auth, calls atomic.Int32
			server := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
				auth.Add(1)
				return nil, errors.New("fixture auth denied")
			}}
			server.AddHostKey(key)
			wantConnections := 1
			if mode == "later transport failure" {
				wantConnections = 2
			}
			if mode == "unsupported type" || mode == "missing authorization callback" {
				wantConnections = 0
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				for n := 0; n < wantConnections; n++ {
					raw, e := l.Accept()
					if e != nil {
						return
					}
					calls.Add(1)
					_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
					if n == 0 {
						c, _, _, _ := ssh.NewServerConn(raw, server)
						if c != nil {
							_ = c.Close()
						}
					} else {
						_, _ = raw.Write([]byte("fixture peer failure\r\n"))
					}
					_ = raw.Close()
				}
			}()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			denied := errors.New("fixture authorization refusal")
			wanted := error(ErrHostKeyCheck)
			count := 0
			kind := ""
			before := func(context.Context) error {
				count++
				if count == 2 && mode == "before next dial" {
					return denied
				}
				if count == 2 && mode == "cancel after first" {
					cancel()
				}
				return nil
			}
			switch mode {
			case "before next dial":
				wanted = denied
			case "exact absent":
				kind = ssh.KeyAlgoECDSA256
				wanted = ErrHostKeyAbsent
			case "unsupported type":
				kind = "ssh-dss"
				wanted = ErrHostKeyDenied
			case "missing authorization callback":
				before = nil
				wanted = ErrHostKeyDenied
			}
			keys, e := NewInspector([]netip.AddrPort{target}).InspectKeys(ctx, target, kind, before)
			if len(keys) != 0 || !errors.Is(e, wanted) {
				t.Fatalf("partial result or unexpected category %v", e)
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("fixture stuck")
			}
			if int(calls.Load()) != wantConnections || auth.Load() != 0 {
				t.Fatal("unexpected connection or authentication")
			}
		})
	}
}

func TestHostKeyAllSupportedTypesAndSelectedProof(t *testing.T) {
	l, target := localProbeListener(t)
	var signers []ssh.Signer
	_, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal("fixture key")
	}
	defer clear(priv)
	key, e := ssh.NewSignerFromKey(priv)
	if e != nil {
		t.Fatal("fixture signer")
	}
	signers = append(signers, key)
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		k, e := ecdsa.GenerateKey(curve, rand.Reader)
		if e != nil {
			t.Fatal("fixture key")
		}
		s, e := ssh.NewSignerFromKey(k)
		if e != nil {
			t.Fatal("fixture signer")
		}
		signers = append(signers, s)
	}
	rsaKey, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal("fixture key")
	}
	rsaSigner, e := ssh.NewSignerFromKey(rsaKey)
	if e != nil {
		t.Fatal("fixture signer")
	}
	signers = append(signers, rsaSigner)
	var auth atomic.Int32
	server := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
		auth.Add(1)
		return nil, errors.New("fixture auth denied")
	}, AuthLogCallback: func(ssh.ConnMetadata, string, error) { auth.Add(1) }}
	for _, s := range signers {
		server.AddHostKey(s)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for n := 0; n < 6; n++ {
			raw, e := l.Accept()
			if e != nil {
				return
			}
			_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
			c, _, _, _ := ssh.NewServerConn(raw, server)
			if c != nil {
				_ = c.Close()
			}
			_ = raw.Close()
		}
	}()
	keys, e := NewInspector([]netip.AddrPort{target}).InspectKeys(t.Context(), target, "", permittedProbe)
	if e != nil || len(keys) != 5 {
		t.Fatalf("incomplete supported list: %v", e)
	}
	for n, s := range signers {
		if keys[n] != (HostKey{Fingerprint: ssh.FingerprintSHA256(s.PublicKey()), KeyType: s.PublicKey().Type()}) {
			t.Fatal("wrong signed key, preference or type")
		}
	}
	// A different explicit action proves only the chosen nonpreferred type.
	selected, e := NewInspector([]netip.AddrPort{target}).InspectKeys(t.Context(), target, keys[3].KeyType, permittedProbe)
	if e != nil || len(selected) != 1 || selected[0] != keys[3] {
		t.Fatal("selected proof was not exact")
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("fixture stuck")
	}
	if auth.Load() != 0 {
		t.Fatal("proof entered auth")
	}
}
