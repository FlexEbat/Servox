//go:build integration

// This file is compiled only for the disposable, loopback-only testhost.
package sshx

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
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
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	key, err := root.ReadFile("client")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := knownhosts.New(filepath.Join(dir, "known_hosts"))
	if err != nil {
		t.Fatal(err)
	}
	// #nosec G704 -- The peer host is the literal IPv4 loopback; the container supplies only a validated uint16 port.
	conn, err := net.DialTimeout("tcp4", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	c, chans, requests, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{User: "servox-test", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: hostKey})
	if err != nil {
		t.Fatal(err)
	}
	client := ssh.NewClient(c, chans, requests)
	defer func() { _ = client.Close() }()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	out, err := session.Output("servox-testhost-check")
	if err != nil {
		tag := strings.TrimPrefix(strings.TrimSpace(string(out)), "servox-testhost: refusal/")
		switch tag {
		case "command", "identity", "init", "sudo-terminal", "sudo-policy", "sudo-runtime", "sudo-pam", "sudo-platform", "sudo-other":
			t.Fatalf("private fixture refused its fixed health check: %s (%v)", tag, err)
		default:
			t.Fatalf("fixed health check failed before a recognized fixture diagnostic: %v", err)
		}
	}
	if strings.TrimSpace(string(out)) != "servox-testhost: key, systemd, sudo OK" {
		t.Fatal("unexpected response from the private test fixture")
	}
}
