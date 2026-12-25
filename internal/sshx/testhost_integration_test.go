//go:build integration

// This file is compiled only for the disposable, loopback-only testhost.
package sshx

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"servox/internal/secrets"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func fixtureAddress(raw string) (string, bool) {
	target, err := netip.ParseAddrPort(raw)
	if err != nil || target.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) || target.Port() == 0 {
		return "", false
	}
	// The engine chooses only a port. No environment input can select a peer host.
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(int(target.Port()))), true
}

// A fixture can report only predeclared categories. Never print peer text in CI.
func fixtureRefusal(out []byte) string {
	tag, ok := strings.CutPrefix(strings.TrimSpace(string(out)), "servox-testhost: refusal/")
	if ok {
		switch tag {
		case "command", "identity", "init", "missing-true", "sudo-terminal", "sudo-no-member", "sudo-denied", "sudo-password", "sudo-runtime", "sudo-pam", "sudo-platform", "sudo-other":
			return tag
		}
	}
	return "unclassified"
}

func TestFixtureRefusalsHaveAnExactProtocolAndNoPeerText(t *testing.T) {
	for in, want := range map[string]string{"servox-testhost: refusal/init\n": "init", "servox-testhost: refusal/sudo-denied": "sudo-denied", "init": "unclassified", "synthetic peer detail": "unclassified", "servox-testhost: refusal/synthetic peer detail": "unclassified", "servox-testhost: refusal/init\nextra": "unclassified"} {
		if got := fixtureRefusal([]byte(in)); got != want {
			t.Fatalf("unexpected fixed diagnostic %s", got)
		}
	}
}
func TestFixtureAddressIsNumericAndLoopbackOnly(t *testing.T) {
	for _, raw := range []string{"", "localhost:59014", "127.0.0.2:59014", "[::1]:59014", "127.0.0.1:0", "127.0.0.1:ssh", "127.0.0.1:65536"} {
		if addr, ok := fixtureAddress(raw); ok || addr != "" {
			t.Errorf("unexpected fixture endpoint %q from %q", addr, raw)
		}
	}
	const local = "127.0.0.1:59014"
	if got, ok := fixtureAddress(local); !ok || got != local {
		t.Fatalf("wrong fixture endpoint %q, %t", got, ok)
	}
}

func TestS0B_10Testhost(t *testing.T) {
	addr, ok := fixtureAddress(os.Getenv("SERVOX_TESTHOST_ADDR"))
	if !ok {
		t.Fatal("make integration must supply an isolated IPv4 loopback fixture with a numeric port")
	}
	dir := os.Getenv("SERVOX_TESTHOST_KEYS")
	if dir == "" {
		t.Fatal("missing disposable key directory")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal("could not open disposable SSH key directory")
	}
	defer func() { _ = root.Close() }()
	key, err := root.ReadFile("client")
	if err != nil {
		t.Fatal("could not read disposable client key")
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		t.Fatal("could not parse disposable client key")
	}
	hostKey, err := knownhosts.New(filepath.Join(dir, "known_hosts"))
	if err != nil {
		t.Fatal("could not load known hosts for the fixture")
	}
	// #nosec G704 -- The peer host is the literal IPv4 loopback; the container supplies only a validated uint16 port.
	conn, err := net.DialTimeout("tcp4", addr, 5*time.Second)
	if err != nil {
		t.Fatal("could not connect to loopback fixture")
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal("could not set fixture connection deadline")
	}
	c, chans, requests, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{User: "servox-test", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: hostKey})
	if err != nil {
		t.Fatal("fixture SSH handshake failed")
	}
	client := ssh.NewClient(c, chans, requests)
	defer func() { _ = client.Close() }()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal("could not open fixture SSH session")
	}
	defer func() { _ = session.Close() }()
	out, err := session.Output("servox-testhost-check")
	if err != nil {
		status := -1
		var failure *ssh.ExitError
		if errors.As(err, &failure) {
			status = failure.ExitStatus()
		}
		t.Fatalf("private fixture refused its fixed health check: %s (exit %d)", fixtureRefusal(out), status)
	}
	if strings.TrimSpace(string(out)) != "servox-testhost: key, systemd, sudo OK" {
		t.Fatal("unexpected response from the private test fixture")
	}
}

// Exercise the real read-only operation with the disposable generated account.
// This integration test never reads host keys or credentials outside the
// fixture directory, and the fixture's forced command denies other requests.
func TestRecordedFactsIsolatedTesthostIntegration(t *testing.T) {
	addr, ok := fixtureAddress(os.Getenv("SERVOX_TESTHOST_ADDR"))
	if !ok {
		t.Fatal("expected isolated IPv4 loopback fixture")
	}
	target, e := netip.ParseAddrPort(addr)
	if e != nil {
		t.Fatal("invalid fixture endpoint")
	}
	dir := os.Getenv("SERVOX_TESTHOST_KEYS")
	if dir == "" {
		t.Fatal("missing disposable key directory")
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal("could not open disposable SSH key directory")
	}
	defer func() { _ = root.Close() }()
	raw, e := root.ReadFile("client")
	if e != nil {
		t.Fatal("missing disposable client key")
	}
	secret := secrets.New(raw)
	clear(raw)
	defer secret.Wipe()
	known, e := root.ReadFile("known_hosts")
	if e != nil {
		t.Fatal("missing fixture known hosts")
	}
	marker, names, key, _, rest, e := ssh.ParseKnownHosts(known)
	if e != nil || marker != "" || len(names) != 1 || names[0] != knownhosts.Normalize(addr) || key.Type() != "ssh-ed25519" || strings.TrimSpace(string(rest)) != "" {
		t.Fatal("invalid exact fixture known-host proof")
	}
	i := NewInspector([]netip.AddrPort{target}, target)
	f, e := i.InspectFacts(t.Context(), target, HostKey{Fingerprint: ssh.FingerprintSHA256(key), KeyType: key.Type()}, AccessCredentials{Username: "servox-test", Method: "key", Secret: secret}, func(context.Context) error { return nil }, func(context.Context) error { return nil })
	if e != nil || !f.Valid() || (f.OSID != "debian" && f.OSID != "rocky") {
		t.Fatal("isolated read-only OS facts not confirmed")
	}
}
