package sshx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"net/netip"
	"servox/internal/secrets"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func accessFixturePin(t *testing.T) (ssh.Signer, HostKey) {
	t.Helper()
	_, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal("synthetic host key")
	}
	t.Cleanup(func() { clear(private) })
	signer, e := ssh.NewSignerFromKey(private)
	if e != nil {
		t.Fatal("synthetic signer")
	}
	return signer, HostKey{Fingerprint: ssh.FingerprintSHA256(signer.PublicKey()), KeyType: signer.PublicKey().Type()}
}
func TestVerifiedAccessTransportRefusalAndCancellation(t *testing.T) {
	for _, mode := range []string{"dial failure", "malformed peer", "cancel before pin", "cancel after credential"} {
		t.Run(mode, func(t *testing.T) {
			l, target := localProbeListener(t)
			signer, pin := accessFixturePin(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			credential := secrets.New([]byte("synthetic-only"))
			defer credential.Wipe()
			in := AccessCredentials{Username: "fixture", Method: "password", Secret: credential}
			if mode == "dial failure" {
				if e := l.Close(); e != nil {
					t.Fatal(e)
				}
				if e := NewInspector([]netip.AddrPort{target}).VerifyAccess(ctx, target, pin, in); !errors.Is(e, ErrHostKeyCheck) {
					t.Fatal("unavailable reserved loopback did not fail cleanly")
				}
				return
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				raw, e := l.Accept()
				if e != nil {
					return
				}
				defer func() { _ = raw.Close() }()
				_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
				switch mode {
				case "malformed peer":
					_, _ = raw.Write([]byte("synthetic malformed peer\r\n"))
				case "cancel before pin":
					_, _ = bufio.NewReader(raw).ReadString('\n')
					cancel()
					var b [1]byte
					_, _ = raw.Read(b[:])
				case "cancel after credential":
					s := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
						cancel()
						return nil, errors.New("synthetic refusal")
					}}
					s.AddHostKey(signer)
					c, _, _, _ := ssh.NewServerConn(raw, s)
					if c != nil {
						_ = c.Close()
					}
				}
			}()
			e := NewInspector([]netip.AddrPort{target}).VerifyAccess(ctx, target, pin, in)
			want := ErrHostKeyCheck
			if mode == "cancel after credential" {
				want = ErrAccessRejected
			}
			if !errors.Is(e, want) {
				t.Fatalf("expected fixed failure category %v, got %v", want, e)
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("synthetic connection remained open")
			}
		})
	}
}

func TestVerifiedAccessRefusesSecondCredentialAfterPartialSuccess(t *testing.T) {
	for _, method := range []string{"password", "key"} {
		t.Run(method, func(t *testing.T) {
			l, target := localProbeListener(t)
			signer, pin := accessFixturePin(t)
			credential := secrets.New([]byte("synthetic-only"))
			defer credential.Wipe()
			in := AccessCredentials{Username: "fixture", Method: method, Secret: credential}
			if method == "key" {
				_, private, e := ed25519.GenerateKey(rand.Reader)
				if e != nil {
					t.Fatal("synthetic auth key")
				}
				defer clear(private)
				block, e := ssh.MarshalPrivateKey(private, "synthetic")
				if e != nil {
					t.Fatal("synthetic PEM")
				}
				raw := pem.EncodeToMemory(block)
				defer clear(raw)
				clear(block.Bytes)
				in.Secret = secrets.New(raw)
				defer in.Secret.Wipe()
			}
			var first, followup atomic.Int32
			server := &ssh.ServerConfig{}
			if method == "key" {
				server.PublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
					first.Add(1)
					return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { followup.Add(1); return nil, nil }}}
				}
			} else {
				server.PasswordCallback = func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
					first.Add(1)
					return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { followup.Add(1); return nil, nil }}}
				}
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
				c, _, _, _ := ssh.NewServerConn(raw, server)
				if c != nil {
					_ = c.Close()
				}
			}()
			e := NewInspector([]netip.AddrPort{target}).VerifyAccess(t.Context(), target, pin, in)
			if !errors.Is(e, ErrAccessRejected) {
				t.Fatal("partial authentication accepted", e)
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("synthetic connection not closed")
			}
			if first.Load() != 1 || followup.Load() != 0 {
				t.Fatal("second credential was transmitted after partial success")
			}
		})
	}
}

type plainAccessSigner struct{ ssh.Signer }

func TestVerifiedAccessRSAAllowsOnlyStrongSigners(t *testing.T) {
	strong, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal("synthetic RSA fixture")
	}
	block, e := ssh.MarshalPrivateKey(strong, "synthetic")
	if e != nil {
		t.Fatal("synthetic RSA PEM")
	}
	raw := pem.EncodeToMemory(block)
	defer clear(raw)
	clear(block.Bytes)
	signer, e := boundedSigner(raw, nil)
	if e != nil {
		t.Fatal("supported RSA rejected", e)
	}
	alg, ok := signer.(ssh.MultiAlgorithmSigner)
	wanted := []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	if !ok || !slices.Equal(alg.Algorithms(), wanted) || !slices.Equal(pinAlgorithms("ssh-rsa")[:2], wanted) {
		t.Fatal("RSA signature policy not pinned to SHA2")
	}
	if _, e = strictAccessSigner(plainAccessSigner{signer}); !errors.Is(e, ErrAccessCredential) {
		t.Fatal("non-algorithm-aware RSA accepted")
	}
	restricted, e := ssh.NewSignerWithAlgorithms(alg, []string{ssh.KeyAlgoRSASHA256})
	if e != nil {
		t.Fatal("synthetic restricted signer", e)
	}
	if _, e = strictAccessSigner(restricted); !errors.Is(e, ErrAccessCredential) {
		t.Fatal("missing RSA signature algorithm accepted")
	}
	weak, e := rsa.GenerateKey(rand.Reader, 1024) // #nosec G403 -- A generated weak fixture is never used for authentication; it must be rejected.
	if e != nil {
		t.Fatal("synthetic weak RSA fixture")
	}
	block, e = ssh.MarshalPrivateKey(weak, "synthetic")
	if e != nil {
		t.Fatal("synthetic weak PEM")
	}
	weakRaw := pem.EncodeToMemory(block)
	defer clear(weakRaw)
	clear(block.Bytes)
	if _, e = boundedSigner(weakRaw, nil); !errors.Is(e, ErrAccessCredential) {
		t.Fatal("weak RSA accepted")
	}
}

func TestVerifiedAccessMalformedKeyFormats(t *testing.T) {
	for _, raw := range [][]byte{[]byte("not PEM"), []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nmalformed"), pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: []byte("invalid")})} {
		if _, e := boundedSigner(raw, nil); !errors.Is(e, ErrAccessCredential) {
			t.Fatal("malformed fixture accepted")
		}
	}
	field := func(s string) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(s))), []byte(s)...) } // #nosec G115 -- fixed small test strings.
	magic := []byte("openssh-key-v1\x00")
	frame := func(fields ...string) []byte {
		out := bytes.Clone(magic)
		for _, s := range fields {
			out = append(out, field(s)...)
		}
		return out
	}
	for _, raw := range [][]byte{nil, magic, append(bytes.Clone(magic), []byte{0, 0, 0, 16, 'x'}...), frame("none"), frame("none", "none"), frame("unsupported", "bcrypt", ""), frame("aes256-ctr", "unsupported", "")} {
		if boundedOpenSSH(raw, true) {
			t.Fatal("malformed encrypted fixture admitted")
		}
	}
}
