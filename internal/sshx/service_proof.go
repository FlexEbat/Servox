package sshx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"net/netip"
	"servox/internal/secrets"
	"time"
)

// serviceProofSigner is scoped to one pinned SSH authentication transcript.
// It owns no private material. The authorization callback opens and wipes the
// current sealed seed in a short local transaction, not across network I/O.
type serviceProofSigner struct {
	ctx               context.Context
	public            ssh.PublicKey
	use               func(context.Context, func(secrets.Secret) error) error
	signed, attempted bool
}

func (s *serviceProofSigner) PublicKey() ssh.PublicKey { return s.public }
func (s *serviceProofSigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	if s.attempted || s.ctx.Err() != nil {
		return nil, ErrAccessRejected
	}
	s.attempted = true
	var signature *ssh.Signature
	e := s.use(s.ctx, func(seed secrets.Secret) error {
		if len(seed.Reveal()) != ed25519.SeedSize {
			return ErrAccessCredential
		}
		private := ed25519.NewKeyFromSeed(seed.Reveal())
		defer clear(private)
		pub, e := ssh.NewPublicKey(private.Public())
		if e != nil || !bytes.Equal(pub.Marshal(), s.public.Marshal()) {
			return ErrAccessCredential
		}
		signature = &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: ed25519.Sign(private, data)}
		return nil
	})
	if e != nil || signature == nil || s.ctx.Err() != nil {
		return nil, ErrAccessRejected
	}
	s.signed = true
	return signature, nil
}

// VerifyServiceKey makes one owner-enabled, pinned authentication attempt with
// the exact card's Ed25519 public key. It neither requests SSH channels nor
// accepts a caller-selected username, signing request or private key.
func (i *Inspector) VerifyServiceKey(ctx context.Context, target netip.AddrPort, pin HostKey, public string, before func(context.Context) error, use func(context.Context, func(secrets.Secret) error) error) error {
	if !i.ServiceProofAllowed(target) || before == nil || use == nil {
		return ErrHostKeyDenied
	}
	key, comment, options, rest, e := ssh.ParseAuthorizedKey([]byte(public))
	if e != nil || key.Type() != ssh.KeyAlgoED25519 || comment != "" || len(options) != 0 || len(rest) != 0 || string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(key))) != public {
		return ErrAccessCredential
	}
	return i.accessGuard(target, pin, func() error {
		return verifyServiceKey(ctx, target, pin, i.serviceProofUser, key, before, use)
	})
}
func verifyServiceKey(ctx context.Context, target netip.AddrPort, pin HostKey, user string, key ssh.PublicKey, before func(context.Context) error, use func(context.Context, func(secrets.Secret) error) error) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return ErrHostKeyCheck
	}
	if e := before(ctx); e != nil {
		return e
	}
	raw, e := (&net.Dialer{}).DialContext(ctx, "tcp", target.String())
	if e != nil {
		return ErrHostKeyCheck
	}
	defer func() { _ = raw.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	if e = before(ctx); e != nil {
		return e
	}
	signer := &serviceProofSigner{ctx: ctx, public: key, use: use}
	var pinned, offered bool
	conn, _, _, e := ssh.NewClientConn(raw, target.String(), &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			if !pinned || offered || ctx.Err() != nil {
				return nil, ErrAccessRejected
			}
			if err := before(ctx); err != nil {
				return nil, err
			}
			offered = true
			return []ssh.Signer{signer}, nil
		})},
		HostKeyAlgorithms: pinAlgorithms(pin.KeyType),
		HostKeyCallback: func(_ string, _ net.Addr, pub ssh.PublicKey) error {
			if pub.Type() != pin.KeyType || ssh.FingerprintSHA256(pub) != pin.Fingerprint {
				return ErrPinnedKeyMismatch
			}
			if err := before(ctx); err != nil {
				return err
			}
			pinned = true
			return nil
		},
	})
	if conn != nil {
		defer func() { _ = conn.Close() }()
	}
	if errors.Is(e, ErrPinnedKeyMismatch) {
		return ErrPinnedKeyMismatch
	}
	if ctx.Err() == nil && e == nil && pinned && offered && signer.signed {
		return nil
	}
	if pinned {
		return ErrAccessRejected
	}
	return ErrHostKeyCheck
}
