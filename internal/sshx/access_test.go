package sshx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net/netip"
	"servox/internal/secrets"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestVerifiedAccessNeverAuthenticatesOnPinMismatch(t *testing.T) {
	for _, mode := range []string{"password", "key", "wrong pin", "wrong type", "wrong password", "no auth", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			l, target := localProbeListener(t)
			_, priv, e := ed25519.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal("fixture host key")
			}
			signer, e := ssh.NewSignerFromKey(priv)
			if e != nil {
				t.Fatal("fixture signer")
			}
			_, client, e := ed25519.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal("fixture client key")
			}
			userSigner, e := ssh.NewSignerFromKey(client)
			if e != nil {
				t.Fatal("fixture client signer")
			}
			pin := HostKey{Fingerprint: ssh.FingerprintSHA256(signer.PublicKey()), KeyType: signer.PublicKey().Type()}
			const pass = "synthetic-only-password"
			var auth, channels atomic.Int32
			server := &ssh.ServerConfig{
				NoClientAuth: mode == "no auth",
				PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
					auth.Add(1)
					if m.User() == "fixture" && string(p) == pass {
						return nil, nil
					}
					return nil, errors.New("fixture denied")
				},
				PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
					auth.Add(1)
					if m.User() == "fixture" && ssh.FingerprintSHA256(k) == ssh.FingerprintSHA256(userSigner.PublicKey()) {
						return nil, nil
					}
					return nil, errors.New("fixture denied")
				},
			}
			server.AddHostKey(signer)
			done := make(chan struct{})
			go func() {
				defer close(done)
				raw, e := l.Accept()
				if e != nil {
					return
				}
				defer func() { _ = raw.Close() }()
				_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
				c, ch, req, e := ssh.NewServerConn(raw, server)
				if e != nil {
					return
				}
				defer func() { _ = c.Close() }()
				go ssh.DiscardRequests(req)
				for channel := range ch {
					channels.Add(1)
					_ = channel.Reject(ssh.Prohibited, "fixture denies channels")
				}
			}()
			credential := secrets.New([]byte(pass))
			defer credential.Wipe()
			in := AccessCredentials{Username: "fixture", Method: "password", Secret: credential}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch mode {
			case "key":
				block, e := ssh.MarshalPrivateKey(client, "fixture")
				if e != nil {
					t.Fatal("fixture marshal")
				}
				encoded := pem.EncodeToMemory(block)
				clear(block.Bytes)
				in.Secret = secrets.New(encoded)
				clear(encoded)
				defer in.Secret.Wipe()
				in.Method = "key"
			case "wrong type":
				pin.KeyType = "ecdsa-sha2-nistp256"
			case "wrong pin":
				pin.Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			case "wrong password":
				in.Secret = secrets.New([]byte("synthetic-wrong"))
				defer in.Secret.Wipe()
			case "canceled":
				cancel()
			}
			got := NewInspector([]netip.AddrPort{target}).VerifyAccess(ctx, target, pin, in)
			switch mode {
			case "password", "key":
				if got != nil {
					t.Fatal("valid synthetic access refused", got)
				}
			case "wrong pin", "wrong type":
				if !errors.Is(got, ErrPinnedKeyMismatch) {
					t.Fatal("wrong pin not rejected")
				}
			case "wrong password", "no auth":
				if !errors.Is(got, ErrAccessRejected) {
					t.Fatal("unverified access accepted")
				}
			case "canceled":
				if got == nil {
					t.Fatal("canceled access accepted")
				}
			}
			if mode == "canceled" {
				_ = l.Close()
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("fixture retained connection")
			}
			if channels.Load() != 0 {
				t.Fatal("access verification opened a channel")
			}
			if (mode == "wrong pin" || mode == "wrong type" || mode == "canceled" || mode == "no auth") && auth.Load() != 0 {
				t.Fatal("credentials transmitted without validated pin")
			}
		})
	}
}

func TestVerifiedAccessBoundedEncryptedKeyAndFailureWindow(t *testing.T) {
	_, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal("synthetic key")
	}
	block, e := ssh.MarshalPrivateKeyWithPassphrase(priv, "synthetic", []byte("fixture-phrase"))
	if e != nil {
		t.Fatal("synthetic encrypted key")
	}
	raw := pem.EncodeToMemory(block)
	defer clear(raw)
	if _, e = boundedSigner(raw, []byte("fixture-phrase")); e != nil {
		t.Fatal("bounded encrypted key rejected")
	}
	for _, p := range [][]byte{nil, []byte("wrong")} {
		if _, e = boundedSigner(raw, p); !errors.Is(e, ErrAccessCredential) {
			t.Fatal("invalid passphrase accepted")
		}
	}
	// Replace only the KDF rounds in this single disposable fixture: never
	// invoke the expensive decoder for an out-of-policy work factor.
	const magic = "openssh-key-v1\x00"
	_, rest, ok := sshString(block.Bytes[len(magic):])
	if !ok {
		t.Fatal("fixture cipher")
	}
	_, rest, ok = sshString(rest)
	if !ok {
		t.Fatal("fixture kdf")
	}
	opts, _, ok := sshString(rest)
	if !ok {
		t.Fatal("fixture options")
	}
	_, rounds, ok := sshString(opts)
	if !ok || len(rounds) != 4 {
		t.Fatal("fixture rounds")
	}
	rounds[0] = 255
	excessive := pem.EncodeToMemory(block)
	defer clear(excessive)
	clear(block.Bytes)
	if _, e = boundedSigner(excessive, []byte("fixture-phrase")); !errors.Is(e, ErrAccessCredential) {
		t.Fatal("unbounded KDF accepted")
	}
	target := netip.MustParseAddrPort("127.0.0.1:1")
	a := NewInspector([]netip.AddrPort{target})
	a.accessFailures = map[netip.AddrPort]accessWindow{target: {count: 3, until: time.Now().Add(time.Minute)}}
	pin := HostKey{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}
	if e = a.VerifyAccess(t.Context(), target, pin, AccessCredentials{}); !errors.Is(e, ErrAccessLimited) {
		t.Fatal("failure window did not prevent attempt")
	}
}

func TestVerifiedAccessRejectsInvalidInputsBeforeContact(t *testing.T) {
	target := netip.MustParseAddrPort("127.0.0.1:1")
	pin := HostKey{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}
	i := NewInspector(nil)
	if !errors.Is(i.VerifyAccess(t.Context(), target, pin, AccessCredentials{}), ErrHostKeyDenied) {
		t.Fatal("unapproved numeric endpoint")
	}
	i = NewInspector([]netip.AddrPort{target})
	if !errors.Is(i.VerifyAccess(t.Context(), target, HostKey{}, AccessCredentials{}), ErrPinnedKeyMismatch) {
		t.Fatal("unpinned verification attempted")
	}
	i.mu.Lock()
	if !errors.Is(i.VerifyAccess(t.Context(), target, pin, AccessCredentials{}), ErrHostKeyBusy) {
		t.Fatal("parallel request accepted")
	}
	i.mu.Unlock()
	for _, c := range []AccessCredentials{{Method: "other"}, {Method: "password"}, {Method: "key"}, {Method: "password", Secret: secrets.New(make([]byte, 1025))}, {Method: "key", Secret: secrets.New([]byte("arbitrary")), Passphrase: secrets.New(make([]byte, 1025))}} {
		i.next = time.Time{}
		if !errors.Is(i.VerifyAccess(t.Context(), target, pin, c), ErrAccessCredential) {
			t.Fatal("invalid credential reached dial")
		}
		c.Secret.Wipe()
		c.Passphrase.Wipe()
	}
	if !errors.Is(i.VerifyAccess(t.Context(), target, pin, AccessCredentials{}), ErrHostKeyBusy) {
		t.Fatal("shared cooldown not applied")
	}
}
