package auth

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"servox/internal/secrets"
	"servox/internal/sshx"
	"servox/internal/store"
	"servox/internal/validate"
	"strings"
	"time"
	"unicode/utf8"
)

var accessUsername = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

type accessVerifier interface {
	VerifyAccess(context.Context, netip.AddrPort, sshx.HostKey, sshx.AccessCredentials) error
}

func parseAccessInput(in Input) (int64, string, sshx.AccessCredentials, error) {
	var creds sshx.AccessCredentials
	id, ok := validate.ParseID(in.ID)
	if !ok {
		return 0, "", creds, store.ErrInventoryNotFound
	}
	rev, ok := field(in.Identity, "endpoint_revision", "")
	if !ok || !validate.EndpointRevision(rev) {
		return 0, "", creds, validation("invalid_json", "endpoint_revision")
	}
	creds.Username, ok = field(in.Identity, "username", "")
	if !ok || !accessUsername.MatchString(creds.Username) {
		return 0, "", creds, validation("username_invalid", "username")
	}
	creds.Method, ok = field(in.Identity, "method", "")
	if !ok {
		return 0, "", creds, validation("invalid_json", "method")
	}
	var secret, pass string
	switch creds.Method {
	case "password":
		if len(in.Identity) != 4 || in.Identity["password"] == nil {
			return 0, "", creds, validation("invalid_json", "")
		}
		secret, ok = field(in.Identity, "password", "")
		if !ok || !validCredential(secret, 1024) {
			return 0, "", creds, validation("credential_invalid", "password")
		}
	case "key":
		if len(in.Identity) != 5 || in.Identity["private_key"] == nil || in.Identity["passphrase"] == nil {
			return 0, "", creds, validation("invalid_json", "")
		}
		secret, ok = field(in.Identity, "private_key", "")
		if !ok || !validCredential(secret, 16384) {
			return 0, "", creds, validation("credential_invalid", "private_key")
		}
		pass, ok = field(in.Identity, "passphrase", "")
		if !ok || len(pass) > 1024 || !utf8.ValidString(pass) || (strings.ContainsRune(pass, 0) || strings.ContainsRune(pass, utf8.RuneError)) {
			return 0, "", creds, validation("credential_invalid", "passphrase")
		}
	default:
		return 0, "", creds, validation("invalid_json", "method")
	}
	creds.Secret = secrets.New([]byte(secret))
	creds.Passphrase = secrets.New([]byte(pass))
	return id, rev, creds, nil
}

func validCredential(s string, max int) bool {
	return len(s) > 0 && len(s) <= max && utf8.ValidString(s) && !strings.ContainsRune(s, 0) && !strings.ContainsRune(s, utf8.RuneError)
}

// VerifyServerAccess is explicitly one authentication check, never a prepared
// server, retained login, session/channel, or claim of current online status.
func (s *Service) VerifyServerAccess(ctx context.Context, session string, input func() (Input, error)) (Result, error) {
	const op = "servers.access.verify"
	var out Result
	if e := s.authorized(ctx, session, op, nil); e != nil {
		return out, e
	}
	in, inputErr := input()
	defer func() {
		for _, raw := range in.Identity {
			clear(raw)
		}
	}()
	var id int64
	var revision string
	var creds sshx.AccessCredentials
	defer func() { creds.Secret.Wipe(); creds.Passphrase.Wipe() }()
	var target inspectionEndpoint
	var pin sshx.HostKey
	var known bool
	e := s.authorized(ctx, session, op, func(t *store.AuthTx, a access) error {
		if inputErr != nil {
			return inputErr
		}
		var e error
		id, revision, creds, e = parseAccessInput(in)
		if e != nil {
			return e
		}
		target, known, e = s.inspectionTarget(t, id, revision, nil)
		if e != nil {
			return e
		}
		row, e := t.InventoryHostKeyTarget(id)
		if e != nil {
			return e
		}
		if row.Pin.Fingerprint == "" {
			return deny(409, "conflict_state")
		}
		pin = sshx.HostKey{Fingerprint: row.Pin.Fingerprint, KeyType: row.Pin.KeyType}
		if e = t.TouchSession(a.s.ID, a.now); e != nil {
			return e
		}
		return s.event(t, withTarget(ctx, "server", id), "server.access_verify_started", "ok", 0)
	})
	if known {
		markKnownHostKeyTarget(ctx, id, e == nil)
	}
	if e != nil {
		return out, e
	}
	verifier, ok := s.hostKeys.(accessVerifier)
	if !ok {
		return out, deny(403, "outbound_denied")
	}
	ioCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if e = s.resolveForInspection(ioCtx, session, op, id, revision, target); e != nil {
		return out, e
	}
	proofErr := verifier.VerifyAccess(ioCtx, target.Address, pin, creds)
	// Wipe known mutable copies as soon as the bounded call returns.
	creds.Secret.Wipe()
	creds.Passphrase.Wipe()
	var rejected error
	e = s.authorized(ctx, session, op, func(t *store.AuthTx, a access) error {
		if _, _, e := s.inspectionTarget(t, id, revision, &target); e != nil {
			return e
		}
		switch {
		case errors.Is(proofErr, sshx.ErrPinnedKeyMismatch):
			changed, e := t.FlagHostKeyMismatch(id, revision)
			if e != nil {
				return e
			}
			if changed {
				if e := s.event(t, withTarget(ctx, "server", id), "server.host_key_changed", "error", 409); e != nil {
					return e
				}
			}
			rejected = deny(409, "host_key_mismatch")
			return s.event(t, withTarget(ctx, "server", id), "", "error", 409)
		case errors.Is(proofErr, sshx.ErrAccessCredential):
			return validation("credential_invalid", "")
		case errors.Is(proofErr, sshx.ErrAccessLimited):
			return &Fault{Status: 429, Code: "rate_limited", RetryAfter: 300}
		case errors.Is(proofErr, sshx.ErrAccessRejected):
			if e := t.RecordAccessOutcome(id, revision, false, a.now); e != nil {
				return e
			}
			rejected = deny(502, "auth_failed")
			return s.event(t, withTarget(ctx, "server", id), "", "error", 502)
		case proofErr != nil:
			return inspectionFailure(proofErr)
		}
		if e := t.RecordAccessOutcome(id, revision, true, a.now); e != nil {
			return e
		}
		return s.event(t, withTarget(ctx, "server", id), "", "ok", 0)
	})
	if e != nil {
		return out, e
	}
	if rejected != nil {
		markTerminalAuditCommitted(ctx)
		return out, rejected
	}
	out.Data = map[string]bool{"verified": true}
	return out, nil
}
