// Package sshx owns SSH protocol operations. Host inspection intentionally
// stops after the server proves possession of a negotiated public host key.
package sshx

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"servox/internal/validate"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

var (
	ErrHostKeyDenied   = errors.New("host key inspection denied")
	ErrHostKeyBusy     = errors.New("host key inspection busy")
	ErrHostKeyCheck    = errors.New("host key inspection failed")
	errCapturedHostKey = errors.New("end handshake before authentication")
)

type HostKey struct {
	Fingerprint string `json:"fingerprint"`
	KeyType     string `json:"key_type"`
}

// Inspector has an immutable exact endpoint allowlist, no DNS lookup, and no
// credentials or SSH session methods. Only one owner-requested proof at a time.
type Inspector struct {
	targets        map[netip.AddrPort]bool
	mu             sync.Mutex
	next           time.Time
	accessFailures map[netip.AddrPort]accessWindow
}

func NewInspector(targets []netip.AddrPort) *Inspector {
	i := &Inspector{targets: make(map[netip.AddrPort]bool, len(targets))}
	for _, target := range targets {
		i.targets[target] = true
	}
	return i
}
func (i *Inspector) Allowed(target netip.AddrPort) bool {
	_, ok := validate.ExactHostKeyTarget(target.Addr().String(), int(target.Port()))
	return ok && i != nil && i.targets[target]
}
func (i *Inspector) Inspect(ctx context.Context, target netip.AddrPort) (HostKey, error) {
	if !i.Allowed(target) {
		return HostKey{}, ErrHostKeyDenied
	}
	if !i.mu.TryLock() {
		return HostKey{}, ErrHostKeyBusy
	}
	defer i.mu.Unlock()
	now := time.Now()
	if now.Before(i.next) {
		return HostKey{}, ErrHostKeyBusy
	}
	defer func() { i.next = time.Now().Add(10 * time.Second) }()
	return inspectHostKey(ctx, target)
}
func inspectHostKey(ctx context.Context, target netip.AddrPort) (HostKey, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	raw, e := (&net.Dialer{}).DialContext(ctx, "tcp", target.String())
	if e != nil {
		return HostKey{}, ErrHostKeyCheck
	}
	defer func() { _ = raw.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	var result HostKey
	// The SSH implementation verifies the key-exchange signature before invoking
	// this callback. Returning the sentinel ends the transport BEFORE user auth.
	// Never return nil, set authentication methods, or open a channel.
	_, _, _, e = ssh.NewClientConn(raw, target.String(), &ssh.ClientConfig{
		User:              "servox-hostkey-check",
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			result = HostKey{Fingerprint: ssh.FingerprintSHA256(key), KeyType: key.Type()}
			return errCapturedHostKey
		},
	})
	if !errors.Is(e, errCapturedHostKey) || ctx.Err() != nil {
		return HostKey{}, ErrHostKeyCheck
	}
	return result, nil
}
