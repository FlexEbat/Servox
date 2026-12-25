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
	ErrHostKeyAbsent   = errors.New("selected host key type not offered")
	errCapturedHostKey = errors.New("end handshake before authentication")
)

type HostKey struct {
	Fingerprint string `json:"fingerprint"`
	KeyType     string `json:"key_type"`
}

// Inspector has an immutable exact endpoint allowlist, no DNS lookup, and no
// retained credentials or general-purpose session API. One owner-requested operation at a time.
type Inspector struct {
	targets             map[netip.AddrPort]bool
	factsTargets        map[netip.AddrPort]bool
	serviceProofTargets map[netip.AddrPort]bool
	serviceProofUser    string
	mu                  sync.Mutex
	next                time.Time
	accessFailures      map[netip.AddrPort]accessWindow
}

func NewInspector(targets []netip.AddrPort, facts ...netip.AddrPort) *Inspector {
	i := &Inspector{targets: make(map[netip.AddrPort]bool, len(targets)), factsTargets: make(map[netip.AddrPort]bool, len(facts))}
	for _, target := range targets {
		i.targets[target] = true
	}
	for _, target := range facts {
		if i.Allowed(target) {
			i.factsTargets[target] = true
		}
	}
	return i
}

// NewInspectorWithServiceProof constructs the additional independent opt-in
// without changing the existing inspection or facts policies.
func NewInspectorWithServiceProof(targets, facts, proof []netip.AddrPort, user string) *Inspector {
	i := NewInspector(targets, facts...)
	i.serviceProofTargets = make(map[netip.AddrPort]bool, len(proof))
	if validate.ServiceProofUser(user) {
		i.serviceProofUser = user
		for _, target := range proof {
			if i.Allowed(target) {
				i.serviceProofTargets[target] = true
			}
		}
	}
	return i
}
func (i *Inspector) ServiceProofAllowed(target netip.AddrPort) bool {
	return i.Allowed(target) && i.serviceProofUser != "" && i.serviceProofTargets[target]
}
func (i *Inspector) ServiceProofAccount() string { return i.serviceProofUser }

func (i *Inspector) FactsAllowed(target netip.AddrPort) bool {
	return i.Allowed(target) && i.factsTargets[target]
}
func (i *Inspector) Allowed(target netip.AddrPort) bool {
	_, ok := validate.ExactHostKeyTarget(target.Addr().String(), int(target.Port()))
	return ok && i != nil && i.targets[target]
}

// InspectKeys makes one explicitly selected proof operation under the same
// single-flight and cooldown as access verification. An empty key type requests
// the complete supported list; otherwise exactly that key type is proved.
// before is the caller's authorization and resolution check for each dial.
func (i *Inspector) InspectKeys(ctx context.Context, target netip.AddrPort, keyType string, before func(context.Context) error) ([]HostKey, error) {
	if !i.Allowed(target) || before == nil || keyType != "" && !validate.HostKeyType(keyType) {
		return nil, ErrHostKeyDenied
	}
	if !i.mu.TryLock() {
		return nil, ErrHostKeyBusy
	}
	defer i.mu.Unlock()
	if time.Now().Before(i.next) {
		return nil, ErrHostKeyBusy
	}
	defer func() { i.next = time.Now().Add(10 * time.Second) }()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	types := []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSA}
	if keyType != "" {
		types = []string{keyType}
	}
	var keys []HostKey
	for _, kind := range types {
		if ctx.Err() != nil {
			return nil, ErrHostKeyCheck
		}
		if e := before(ctx); e != nil {
			return nil, e
		}
		key, e := inspectHostKey(ctx, target, kind)
		if errors.Is(e, ErrHostKeyAbsent) {
			continue
		}
		if e != nil {
			return nil, e
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, ErrHostKeyAbsent
	}
	return keys, nil
}

func inspectHostKey(ctx context.Context, target netip.AddrPort, kind string) (HostKey, error) {
	raw, e := (&net.Dialer{}).DialContext(ctx, "tcp", target.String())
	if e != nil {
		return HostKey{}, ErrHostKeyCheck
	}
	defer func() { _ = raw.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	var result HostKey
	algorithms := []string{kind}
	if kind == ssh.KeyAlgoRSA {
		algorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	// The SSH implementation verifies the key-exchange signature before invoking
	// this callback. Returning the sentinel ends the transport BEFORE user auth.
	// Never return nil, set authentication methods, or open a channel.
	_, _, _, e = ssh.NewClientConn(raw, target.String(), &ssh.ClientConfig{
		User:              "servox-hostkey-check",
		HostKeyAlgorithms: algorithms,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			result = HostKey{Fingerprint: ssh.FingerprintSHA256(key), KeyType: key.Type()}
			return errCapturedHostKey
		},
	})
	if ctx.Err() != nil {
		return HostKey{}, ErrHostKeyCheck
	}
	// Classify only the library's typed negotiation category, never its raw
	// peer-controlled algorithm lists or error text. Other errors abort the list.
	var negotiation *ssh.AlgorithmNegotiationError
	if errors.As(e, &negotiation) && negotiation.What == "host key" {
		return HostKey{}, ErrHostKeyAbsent
	}
	if !errors.Is(e, errCapturedHostKey) || result.KeyType != kind {
		return HostKey{}, ErrHostKeyCheck
	}
	return result, nil
}
