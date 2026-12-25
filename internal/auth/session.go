package auth

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"servox/internal/secrets"
	"servox/internal/sshx"
	"servox/internal/store"
	"servox/internal/validate"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Fault struct {
	Status      int
	Code, Field string
	RetryAfter  int
}

func (f *Fault) Error() string            { return f.Code }
func deny(status int, code string) *Fault { return &Fault{Status: status, Code: code} }
func validation(code validate.Code, field string) error {
	return &Fault{Status: 400, Code: string(code), Field: field}
}
func MapError(e error) *Fault {
	var f *Fault
	var inv *store.InventoryValidation
	switch {
	case errors.As(e, &f):
		return f
	case errors.As(e, &inv):
		field, _, _ := strings.Cut(string(inv.Code), "_")
		return &Fault{Status: 400, Code: string(inv.Code), Field: field}
	case errors.Is(e, store.ErrInventoryNotFound):
		return deny(404, "not_found")
	case errors.Is(e, store.ErrInventoryNameTaken):
		return &Fault{Status: 409, Code: "name_taken", Field: "name"}
	case errors.Is(e, store.ErrInventoryGroup):
		return &Fault{Status: 400, Code: "group_id_invalid", Field: "group_id"}
	case errors.Is(e, store.ErrInventoryConflict):
		return deny(409, "conflict_state")
	case errors.Is(e, store.ErrInventoryJumpInUse):
		return deny(409, "jump_in_use")
	case errors.Is(e, store.ErrInventoryBusy):
		return deny(409, "server_busy")
	case errors.Is(e, store.ErrInventoryConfirmation):
		return &Fault{Status: 400, Code: "confirmation_required", Field: "confirm_name"}
	case errors.Is(e, store.ErrUsernameTaken):
		return deny(409, "username_taken")
	case errors.Is(e, store.ErrLastAdmin):
		return deny(409, "last_admin")
	default:
		return deny(500, "internal_error")
	}
}

type Service struct {
	candidateGeneration string
	guard               outbound
	hostKeys            hostKeyInspector
	hostNames           hostNamePolicy
	redirectURI         string
	db                  *store.Store
	key                 secrets.Secret
	now                 func() time.Time
	dummy               string
}

var defaultDummy = sync.OnceValue(func() string { return hashPassword(token(), policy) })

func New(db *store.Store, key secrets.Secret) *Service {
	return &Service{candidateGeneration: token(), db: db, key: key, now: time.Now, dummy: defaultDummy(), hostKeys: sshx.NewInspector(nil)}
}

type Client struct{ IP, Agent string }
type Result struct {
	targetUserID, inventoryTarget    int64   // Trusted SQLite result for the successful audit entry only.
	inventoryTargets                 []int64 // Trusted batch result for per-card success audits.
	Data                             any
	Session, Pre, TemporaryPassword  string `json:"-"`
	Clear, ClearPre, PreserveSession bool
}
type Policies struct {
	trustIDP   bool
	Require2FA bool `json:"require_2fa"`
	Local      bool `json:"local_login_enabled"`
	Idle       int  `json:"idle_minutes"`
	Absolute   int  `json:"absolute_hours"`
}

func policies(t *store.AuthTx) (Policies, error) {
	var p Policies
	for _, it := range []struct {
		k    string
		dest *bool
	}{{"auth.require_2fa", &p.Require2FA}, {"auth.local_login_enabled", &p.Local}} {
		v, e := t.Setting(it.k)
		if e != nil {
			return p, e
		}
		if v != "true" && v != "false" {
			return p, errors.New("invalid authentication policy")
		}
		*it.dest = v == "true"
	}
	for _, it := range []struct {
		k        string
		min, max int
		dst      *int
	}{{"session.idle_minutes", 5, 1440, &p.Idle}, {"session.absolute_hours", 1, 168, &p.Absolute}} {
		v, e := t.Setting(it.k)
		if e != nil {
			return p, e
		}
		n, e := strconv.Atoi(v)
		if e != nil || n < it.min || n > it.max {
			return p, errors.New("invalid session policy")
		}
		*it.dst = n
	}
	return p, nil
}
func clip(v string, max int) string {
	s := []rune(v)
	if len(s) > max {
		s = s[:max]
	}
	return string(s)
}
func issue(t *store.AuthTx, u store.User, p Policies, c Client, now time.Time) (Result, error) {
	raw := token()
	s := store.Session{ID: digest(raw), UserID: u.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour * time.Duration(p.Absolute)), IP: clip(c.IP, 64), UserAgent: clip(c.Agent, 200)}
	if e := t.PurgeExpiredSessions(now); e != nil {
		return Result{}, e
	}
	if e := t.CreateSession(s); e != nil {
		return Result{}, e
	}
	return Result{Session: raw, Data: map[string]any{"user": u.UserView, "needs_enrollment": needsEnrollment(u, p), "must_change_password": u.MustChangePassword}}, nil
}
func (s *Service) pepper(t *store.AuthTx) (secrets.Secret, error) {
	const name = "recovery_hmac"
	const purpose = "meta.recovery_hmac"
	v, e := t.Meta(name)
	if e != nil {
		return secrets.Secret{}, e
	}
	if v != "" {
		return secrets.Open(s.key, purpose, 0, v)
	}
	used, e := t.HasRecoveryCodes()
	if e != nil {
		return secrets.Secret{}, e
	}
	if used {
		return secrets.Secret{}, secrets.ErrDecrypt
	}
	derived, e := hkdf.Key(sha256.New, s.key.Reveal(), nil, "Servox recovery-code HMAC key v1", 32)
	if e != nil {
		return secrets.Secret{}, e // servox-cov:uncovered: HKDF-SHA-256 rejects only excessive output length; this version requests exactly 32 bytes.
	}
	key := secrets.New(derived)
	clear(derived)
	v, e = secrets.Seal(s.key, purpose, 0, key)
	if e == nil {
		e = t.SetMeta(name, v)
	}
	if e != nil {
		key.Wipe()
		return secrets.Secret{}, e
	}
	return key, nil
}
func (s *Service) recovery(t *store.AuthTx, id int64) ([]string, error) {
	key, e := s.pepper(t)
	if e != nil {
		return nil, e
	}
	defer key.Wipe()
	codes, hs := recoverySet(key)
	return codes, t.ReplaceRecoveryCodes(id, hs)
}
func (s *Service) factor(t *store.AuthTx, u store.User, code string, now time.Time) error {
	if !u.TOTPEnabled {
		return deny(403, "step_up_required")
	}
	code = strings.TrimSpace(code)
	if len(code) == 10 {
		key, e := s.pepper(t)
		if e != nil {
			return e
		}
		defer key.Wipe()
		ok, e := t.ConsumeRecoveryCode(u.ID, mac(key, normalizeRecovery(code)), now)
		if e == nil && !ok {
			return deny(401, "recovery_code_invalid")
		}
		return e
	}
	seed, e := secrets.Open(s.key, seedPurpose, u.ID, u.SecretEnc)
	if e != nil {
		return e
	}
	defer seed.Wipe()
	step, ok := matchTOTP(string(seed.Reveal()), code, now)
	if !ok {
		return deny(401, "totp_invalid")
	}
	advanced, e := t.SetTOTPStep(u.ID, step)
	if e == nil && !advanced {
		return deny(401, "totp_invalid")
	}
	return e
}
func (s *Service) Bootstrap(ctx context.Context) (string, error) {
	var raw string
	e := s.db.AuthTransaction(ctx, func(t *store.AuthTx) error {
		n, e := t.CountUsers()
		if e != nil || n > 0 {
			return e
		}
		active, e := t.Meta("setup_active")
		if e != nil || active != "" {
			return e
		}
		spent, e := t.Meta("setup_spent")
		if e != nil || spent != "" {
			return e
		}
		raw = token()
		return t.SetMeta("setup_active", digest(raw))
	})
	if e != nil {
		return "", e
	}
	return raw, nil
}
func (s *Service) NeedsSetup(ctx context.Context) (bool, error) {
	n, e := s.db.CountUsers(ctx)
	return n == 0, e
}
func firstProfile(name string) validate.UserInput {
	return validate.UserInput{Username: name, Locale: "ru", Theme: "system", Timezone: "UTC"}
}
func (s *Service) Setup(ctx context.Context, token, name, password string) (Result, error) {
	var out Result
	provided := digest(token)
	e := s.db.AuthTransaction(ctx, func(t *store.AuthTx) error {
		n, e := t.CountUsers()
		if e != nil {
			return e
		}
		if n != 0 {
			spent, e := t.Meta("setup_spent")
			if e != nil {
				return e
			}
			canonical, _ := validate.Username(name)
			receipt := digest(provided + "\x00" + canonical)
			if token != "" && subtle.ConstantTimeCompare([]byte(spent), []byte(receipt)) == 1 {
				return deny(409, "conflict_state")
			}
			return deny(404, "not_found")
		}
		active, e := t.Meta("setup_active")
		if e != nil {
			return e
		}
		if token == "" || subtle.ConstantTimeCompare([]byte(active), []byte(provided)) != 1 {
			return deny(403, "setup_token_invalid")
		}
		p, c := validate.User(firstProfile(name))
		if c != "" {
			return validation(c, "username")
		}
		if c = validate.Password(password, p.Username); c != "" {
			return validation(c, "password")
		}
		u, e := t.CreateUser(store.NewUser{Profile: p, Role: store.RoleAdmin, Hash: hashPassword(password, policy)}, s.now())
		if e != nil {
			return e
		}
		if e = t.SetMeta("setup_spent", digest(active+"\x00"+p.Username)); e != nil {
			return e
		}
		if e = t.SetMeta("setup_active", ""); e != nil {
			return e
		}
		out.Data = u.UserView
		markActor(ctx, "user", u.ID, u.Username)
		return s.event(t, ctx, "", "ok", 0)
	})
	return out, e
}
