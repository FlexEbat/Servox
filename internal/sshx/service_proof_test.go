package sshx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"golang.org/x/crypto/ssh"
	"net/netip"
	"servox/internal/secrets"
	"sync/atomic"
	"testing"
	"time"
)

func TestServiceProofOnePinnedAuthenticationOnly(t *testing.T) {
	for _, mode := range []string{"good", "denied", "wrong_pin", "preflight", "post_kex", "sign_revoked", "wrong_public", "wrong_seed", "no_auth", "pre_kex", "pre_auth", "canceled", "dial_canceled", "cancel_kex", "malformed", "partial"} {
		t.Run(mode, func(t *testing.T) {
			l, target := localProbeListener(t)
			_, host, e := ed25519.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			defer clear(host)
			h, e := ssh.NewSignerFromKey(host)
			if e != nil {
				t.Fatal(e)
			}
			public, priv, e := ed25519.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			defer clear(priv)
			other, otherPriv, e := ed25519.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			defer clear(otherPriv)
			p, e := ssh.NewPublicKey(public)
			if e != nil {
				t.Fatal(e)
			}
			wrong, e := ssh.NewPublicKey(other)
			if e != nil {
				t.Fatal(e)
			}
			expected := p
			pin := HostKey{Fingerprint: ssh.FingerprintSHA256(h.PublicKey()), KeyType: h.PublicKey().Type()}
			var offers, channels, requests atomic.Int32
			server := &ssh.ServerConfig{NoClientAuth: mode == "no_auth", PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
				offers.Add(1)
				if m.User() == "fixture" && bytes.Equal(k.Marshal(), expected.Marshal()) {
					return nil, nil
				}
				return nil, errors.New("synthetic peer refusal")
			}}
			if mode == "partial" {
				server.VerifiedPublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey, *ssh.Permissions, string) (*ssh.Permissions, error) {
					return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
						offers.Add(1)
						return nil, errors.New("fixture second key must not be sent")
					}}}
				}
			}
			server.AddHostKey(h)
			done := make(chan struct{})
			go func() {
				defer close(done)
				raw, e := l.Accept()
				if e != nil {
					return
				}
				defer func() { _ = raw.Close() }()
				_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
				conn, ch, req, e := ssh.NewServerConn(raw, server)
				if e != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				go func() {
					for r := range req {
						requests.Add(1)
						_ = r.Reply(false, nil)
					}
				}()
				for c := range ch {
					channels.Add(1)
					_ = c.Reject(ssh.Prohibited, "fixture denies channels")
				}
			}()
			proofTargets := []netip.AddrPort{target}
			if mode == "denied" {
				proofTargets = nil
			}
			i := NewInspectorWithServiceProof([]netip.AddrPort{target}, nil, proofTargets, "fixture")
			if mode == "wrong_pin" {
				pin.Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			}
			if mode == "wrong_public" {
				p = wrong
			}
			count, signs := 0, 0
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			publicLine := string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(p)))
			if mode == "malformed" {
				publicLine += " bad"
			}
			e = i.VerifyServiceKey(ctx, target, pin, publicLine, func(context.Context) error {
				count++
				if mode == "dial_canceled" && count == 1 {
					cancel()
				}
				if mode == "cancel_kex" && count == 2 {
					cancel()
					select {
					case <-done:
					case <-time.After(5 * time.Second):
						t.Fatal("cancel failed to close raw fixture")
					}
					return ctx.Err()
				}
				if mode == "preflight" || mode == "post_kex" && count == 3 || mode == "pre_kex" && count == 2 || mode == "pre_auth" && count == 4 {
					return errors.New("fixture preflight refused")
				}
				return nil
			}, func(_ context.Context, sign func(secrets.Secret) error) error {
				signs++
				if mode == "sign_revoked" {
					return errors.New("fixture revoked")
				}
				seed := priv.Seed()
				if mode == "wrong_seed" {
					clear(seed)
					seed = otherPriv.Seed()
				}
				defer clear(seed)
				s := secrets.New(seed)
				defer s.Wipe()
				return sign(s)
			})
			if mode == "denied" || mode == "preflight" || mode == "canceled" || mode == "dial_canceled" || mode == "malformed" {
				_ = l.Close()
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("transport retained")
			}
			if (e == nil) != (mode == "good") {
				t.Fatal("wrong proof outcome", mode, e)
			}
			if channels.Load() != 0 || requests.Load() != 0 {
				t.Fatal("proof requested channel or forwarding")
			}
			if (mode == "wrong_pin" || mode == "preflight" || mode == "denied" || mode == "post_kex" || mode == "no_auth") && (offers.Load() != 0 || signs != 0) {
				t.Fatal("credential offered before authorization")
			}
			if mode == "partial" && (offers.Load() != 1 || signs != 1) {
				t.Fatal("partial auth retried service credential")
			}
			if mode == "good" && (offers.Load() == 0 || signs != 1) {
				t.Fatal("no real signed proof")
			}
		})
	}
}

func TestServiceProofSignerOneSignatureAndShortSeedRefusal(t *testing.T) {
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(priv)
	p, e := ssh.NewPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	for _, size := range []int{31, 32} {
		var calls int
		s := &serviceProofSigner{ctx: t.Context(), public: p, use: func(_ context.Context, sign func(secrets.Secret) error) error {
			calls++
			seed := priv.Seed()
			defer clear(seed)
			v := secrets.New(seed[:size])
			defer v.Wipe()
			return sign(v)
		}}
		msg := []byte("synthetic signing unit fixture")
		sig, e := s.Sign(rand.Reader, msg)
		if size == 31 {
			if e == nil || sig != nil {
				t.Fatal("short seed signed")
			}
		} else if e != nil || p.Verify(msg, sig) != nil {
			t.Fatal("wrong fixture signature")
		}
		if sig, e = s.Sign(rand.Reader, msg); e == nil || sig != nil || calls != 1 {
			t.Fatal("signer reused")
		}
	}
}
