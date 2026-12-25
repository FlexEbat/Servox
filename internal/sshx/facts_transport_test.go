package sshx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"golang.org/x/crypto/ssh"
	"net/netip"
	"servox/internal/secrets"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRecordedFactsSinglePinnedReadOnlySession(t *testing.T) {
	for _, mode := range []string{"good", "denied", "wrong pin", "wrong credential", "no auth", "reauthorization denied", "pre-dial denied", "cancel before channel", "channel rejected", "bad data", "oversized", "stderr", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			l, target := localProbeListener(t)
			_, priv, e := ed25519.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal("fixture key")
			}
			signer, e := ssh.NewSignerFromKey(priv)
			if e != nil {
				t.Fatal("fixture signer")
			}
			pin := HostKey{Fingerprint: ssh.FingerprintSHA256(signer.PublicKey()), KeyType: signer.PublicKey().Type()}
			var auths, channels, commands, other atomic.Int32
			server := &ssh.ServerConfig{NoClientAuth: mode == "no auth", PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
				auths.Add(1)
				if m.User() == "fixture" && string(p) == "fixture-secret" {
					return nil, nil
				}
				return nil, errors.New("fixture refusal")
			}}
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
					if mode == "channel rejected" {
						_ = channel.Reject(ssh.Prohibited, "fixture refusal")
						continue
					}
					if channel.ChannelType() != "session" {
						other.Add(1)
						_ = channel.Reject(ssh.Prohibited, "fixture")
						continue
					}
					s, req, e := channel.Accept()
					if e != nil {
						return
					}
					for r := range req {
						var command struct{ Command string }
						if r.Type != "exec" || ssh.Unmarshal(r.Payload, &command) != nil || command.Command != factsCommand {
							other.Add(1)
							_ = r.Reply(false, nil)
							continue
						}
						commands.Add(1)
						_ = r.Reply(true, nil)
						payload := "ID=debian\nVERSION_ID=12\n\n--servox-facts-v1--\n6.1.0-42-amd64\nx86_64\n"
						switch mode {
						case "bad data":
							payload = "bad"
						case "oversized":
							payload = strings.Repeat("x", factsMaxOutput+1)
						case "stderr":
							_, _ = s.Stderr().Write([]byte("fixture sensitive peer error"))
						case "canceled":
							<-time.After(2500 * time.Millisecond)
						}
						_, _ = s.Write([]byte(payload))
						_, _ = s.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
						_ = s.Close()
						break
					}
					_ = s.Close()
				}
			}()
			creds := AccessCredentials{Username: "fixture", Method: "password", Secret: secrets.New([]byte("fixture-secret"))}
			defer creds.Secret.Wipe()
			if mode == "wrong pin" {
				pin.Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			}
			if mode == "wrong credential" {
				creds.Secret.Wipe()
				creds.Secret = secrets.New([]byte("wrong"))
			}
			allowed := []netip.AddrPort{target}
			if mode == "denied" {
				allowed = nil
			}
			i := NewInspector([]netip.AddrPort{target}, allowed...)
			ctx := t.Context()
			var cancel context.CancelFunc
			switch mode {
			case "canceled":
				ctx, cancel = context.WithTimeout(ctx, 1500*time.Millisecond)
				defer cancel()
			case "cancel before channel":
				ctx, cancel = context.WithCancel(ctx)
				defer cancel()
			}
			f, e := i.InspectFacts(ctx, target, pin, creds, func(context.Context) error {
				if mode == "pre-dial denied" {
					return errors.New("revoked before dial")
				}
				return nil
			}, func(context.Context) error {
				if mode == "reauthorization denied" {
					return errors.New("revoked")
				}
				if mode == "cancel before channel" {
					cancel()
				}
				return nil
			})
			if mode == "denied" || mode == "pre-dial denied" {
				_ = l.Close()
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("retained fixture connection")
			}
			if mode == "good" {
				if e != nil || f.OSID != "debian" || commands.Load() != 1 || channels.Load() != 1 {
					t.Fatal("valid exact facts refused")
				}
			} else if e == nil || f.OSID != "" {
				t.Fatal("invalid or partial facts returned")
			}
			switch mode {
			case "denied", "wrong pin", "wrong credential", "no auth", "reauthorization denied", "pre-dial denied", "cancel before channel":
				if channels.Load() != 0 || commands.Load() != 0 {
					t.Fatal("channel before authorization")
				}
			}
			if mode == "canceled" && (commands.Load() != 1 || channels.Load() != 1) {
				t.Fatal("deadline fixture never entered the bounded command")
			}
			if (mode == "wrong pin" || mode == "denied" || mode == "pre-dial denied" || mode == "no auth") && auths.Load() != 0 {
				t.Fatal("credential before pin or policy")
			}
			if other.Load() != 0 || commands.Load() > 1 || channels.Load() > 1 || auths.Load() > 1 {
				t.Fatal("unexpected command/channel/auth")
			}
		})
	}
}
