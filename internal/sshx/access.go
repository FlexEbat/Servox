package sshx

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"net"
	"net/netip"
	"servox/internal/secrets"
	"servox/internal/validate"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
)

var (
	ErrPinnedKeyMismatch = errors.New("pinned host key mismatch")
	ErrAccessRejected    = errors.New("authentication not verified")
	ErrAccessCredential  = errors.New("unsupported access credential")
	ErrAccessLimited     = errors.New("access verification temporarily limited")
)

type accessWindow struct {
	count int
	until time.Time
}

// AccessCredentials is one request's material, never persisted. Callers own
// and wipe these buffers. The SSH library may retain temporary GC-managed copies.
type AccessCredentials struct {
	Username, Method   string
	Secret, Passphrase secrets.Secret
}

// VerifyAccess uses the same owner's literal endpoint policy, single-flight
// lock and cooldown as inspection. An accepted authentication is immediately
// disconnected without requesting any channel or remote command.
func (i *Inspector) VerifyAccess(ctx context.Context, target netip.AddrPort, pin HostKey, in AccessCredentials) error {
	if !i.Allowed(target) {
		return ErrHostKeyDenied
	}
	if !validate.HostFingerprint(pin.Fingerprint) || !validate.HostKeyType(pin.KeyType) {
		return ErrPinnedKeyMismatch
	}
	if !i.mu.TryLock() {
		return ErrHostKeyBusy
	}
	defer i.mu.Unlock()
	now := time.Now()
	if now.Before(i.next) {
		return ErrHostKeyBusy
	}
	defer func() { i.next = time.Now().Add(10 * time.Second) }()
	window := i.accessFailures[target]
	if !now.Before(window.until) {
		window = accessWindow{until: now.Add(5 * time.Minute)}
	}
	if window.count >= 3 {
		return ErrAccessLimited
	}
	e := verifyAccess(ctx, target, pin, in)
	if errors.Is(e, ErrAccessRejected) {
		if i.accessFailures == nil {
			i.accessFailures = make(map[netip.AddrPort]accessWindow)
		}
		window.count++
		i.accessFailures[target] = window
	} else if e == nil {
		delete(i.accessFailures, target)
	}
	return e
}

func verifyAccess(ctx context.Context, target netip.AddrPort, pin HostKey, in AccessCredentials) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var started, pinVerified bool
	if ctx.Err() != nil {
		return ErrHostKeyCheck
	}
	method, e := accessAuth(in, &started)
	if e != nil {
		return e
	}
	raw, e := (&net.Dialer{}).DialContext(ctx, "tcp", target.String())
	if e != nil {
		return ErrHostKeyCheck
	}
	defer func() { _ = raw.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	conn, _, _, e := ssh.NewClientConn(raw, target.String(), &ssh.ClientConfig{
		User:              in.Username,
		Auth:              []ssh.AuthMethod{method},
		HostKeyAlgorithms: pinAlgorithms(pin.KeyType),
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if key.Type() != pin.KeyType || ssh.FingerprintSHA256(key) != pin.Fingerprint {
				return ErrPinnedKeyMismatch
			}
			pinVerified = true
			return nil
		},
	})
	if conn != nil {
		_ = conn.Close()
	}
	if ctx.Err() != nil {
		if started {
			return ErrAccessRejected
		}
		return ErrHostKeyCheck
	}
	if errors.Is(e, ErrPinnedKeyMismatch) {
		return ErrPinnedKeyMismatch
	}
	if started && e == nil {
		return nil
	}
	if e == nil || pinVerified {
		return ErrAccessRejected
	}
	return ErrHostKeyCheck
}

func pinAlgorithms(keyType string) []string {
	preferred := []string{keyType}
	if keyType == "ssh-rsa" {
		preferred = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	// Prefer the pinned type. If the peer removed it, a different supported
	// signed key is observed only to detect a mismatch BEFORE authentication.
	for _, k := range []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256} {
		if !slices.Contains(preferred, k) {
			preferred = append(preferred, k)
		}
	}
	return preferred
}

func accessAuth(in AccessCredentials, started *bool) (ssh.AuthMethod, error) {
	if in.Method == "password" {
		if len(in.Secret.Reveal()) == 0 || len(in.Secret.Reveal()) > 1024 || len(in.Passphrase.Reveal()) != 0 {
			return nil, ErrAccessCredential
		}
		return ssh.PasswordCallback(func() (string, error) {
			if *started {
				return "", ErrAccessRejected
			}
			*started = true
			return string(in.Secret.Reveal()), nil
		}), nil
	}
	if in.Method != "key" {
		return nil, ErrAccessCredential
	}
	key, e := boundedSigner(in.Secret.Reveal(), in.Passphrase.Reveal())
	if e != nil {
		return nil, e
	}
	return ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
		if *started {
			return nil, ErrAccessRejected
		}
		*started = true
		return []ssh.Signer{key}, nil
	}), nil
}

// A hostile encrypted OpenSSH key can specify arbitrary bcrypt work. Bound the
// input and its KDF before invoking the library. Only ordinary OpenSSH PEM is
// accepted; certificate, agent, hardware-backed and other formats are omitted.
func boundedSigner(raw, pass []byte) (ssh.Signer, error) {
	if len(raw) == 0 || len(raw) > 16384 || len(pass) > 1024 {
		return nil, ErrAccessCredential
	}
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("-----BEGIN OPENSSH PRIVATE KEY-----")) {
		return nil, ErrAccessCredential
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "OPENSSH PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrAccessCredential
	}
	defer clear(block.Bytes)
	if !boundedOpenSSH(block.Bytes, len(pass) != 0) {
		return nil, ErrAccessCredential
	}
	var key ssh.Signer
	var e error
	if len(pass) > 0 {
		key, e = ssh.ParsePrivateKeyWithPassphrase(raw, pass)
	} else {
		key, e = ssh.ParsePrivateKey(raw)
	}
	if e != nil || !validate.HostKeyType(key.PublicKey().Type()) {
		return nil, ErrAccessCredential
	}
	return strictAccessSigner(key)
}

// Apply RSA signature policy separately from parsing the wire representation.
// Both the parsed signer and any future signer implementation must fail closed
// unless they expose the supported SHA-2 algorithms.
func strictAccessSigner(key ssh.Signer) (ssh.Signer, error) {
	if k, ok := key.PublicKey().(ssh.CryptoPublicKey); ok {
		if r, ok := k.CryptoPublicKey().(*rsa.PublicKey); ok {
			if r.N.BitLen() < 2048 || r.N.BitLen() > 4096 {
				return nil, ErrAccessCredential
			}
			algorithm, ok := key.(ssh.AlgorithmSigner)
			if !ok {
				return nil, ErrAccessCredential
			}
			strict, e := ssh.NewSignerWithAlgorithms(algorithm, []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256})
			if e != nil {
				return nil, ErrAccessCredential
			}
			return strict, nil
		}
	}
	return key, nil
}

func sshString(b []byte) (value, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := int64(binary.BigEndian.Uint32(b))
	if n > int64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

func boundedOpenSSH(raw []byte, encrypted bool) bool {
	const magic = "openssh-key-v1\x00"
	if len(raw) < len(magic) || string(raw[:len(magic)]) != magic {
		return false
	}
	cipher, rest, ok := sshString(raw[len(magic):])
	if !ok {
		return false
	}
	kdf, rest, ok := sshString(rest)
	if !ok {
		return false
	}
	options, _, ok := sshString(rest)
	if !ok {
		return false
	}
	if !encrypted {
		return string(cipher) == "none" && string(kdf) == "none" && len(options) == 0
	}
	if (string(cipher) != "aes256-ctr" && string(cipher) != "aes256-cbc") || string(kdf) != "bcrypt" {
		return false
	}
	salt, rounds, ok := sshString(options)
	return ok && len(salt) >= 16 && len(salt) <= 64 && len(rounds) == 4 && binary.BigEndian.Uint32(rounds) >= 1 && binary.BigEndian.Uint32(rounds) <= 32
}
