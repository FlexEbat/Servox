package auth

import (
	"context"
	"encoding/json"
	"errors"
	"servox/internal/audit"
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/internal/validate"
	"strconv"
	"strings"
	"time"
)

type Input struct {
	MaintenanceTargets []store.MaintenanceTarget `json:"-"`

	InventoryFilter store.InventoryFilter      `json:"-"`
	Identity        map[string]json.RawMessage `json:"-"`
	Filter          audit.Filter               `json:"-"`
	Token           string                     `json:"token"`
	Username        string                     `json:"username"`
	Password        string                     `json:"password"`
	NewPassword     string                     `json:"new_password"`
	Code            string                     `json:"code"`
	DisplayName     *string                    `json:"display_name"`
	Email           *string                    `json:"email"`
	Role            *string                    `json:"role"`
	Locale          *string                    `json:"locale"`
	Theme           *string                    `json:"theme"`
	Timezone        *string                    `json:"timezone"`
	Disabled        *bool                      `json:"disabled"`
	ID              string                     `json:"-"`
	Page            store.Page                 `json:"-"`
}
type access struct {
	u   store.User
	s   store.Session
	p   Policies
	now time.Time
}

func (a access) restricted() bool {
	return a.u.MustChangePassword || needsEnrollment(a.u, a.p)
}

// authorized uses a short transaction. A nil action is only a preflight: the
// caller must authorize again atomically with the operation after reading input.
func (s *Service) authorized(ctx context.Context, raw, op string, act func(*store.AuthTx, access) error) error {
	var retired bool
	err := s.db.AuthTransaction(ctx, func(t *store.AuthTx) error {
		now := s.now().UTC()
		ss, ok, e := t.GetSession(digest(raw))
		if e != nil {
			return e
		}
		if !ok {
			return deny(401, "unauthenticated")
		}
		u, found, e := t.GetUser(ss.UserID)
		if e != nil {
			return e
		}
		p, e := policies(t)
		if e != nil {
			return e
		}
		if !found || u.Disabled {
			return deny(401, "unauthenticated")
		}
		if ss.Expired(now, time.Duration(p.Idle)*time.Minute, time.Duration(p.Absolute)*time.Hour) {
			// Commit retirement before returning 401; relaxing a policy must never
			// restore a session already observed to have expired.
			retired = true
			_, e = t.DeleteSession(ss.ID, ss.UserID)
			return e
		}
		if e = applyOIDCPolicy(t, u, &p); e != nil {
			return e
		}
		markActor(ctx, "user", u.ID, u.Username)
		a := access{u, ss, p, now}
		if a.restricted() {
			allowed := op == "me" || op == "logout" || (u.MustChangePassword && op == "password") || (!u.MustChangePassword && (op == "enroll" || op == "enable"))
			if !allowed {
				return deny(403, "step_up_required")
			}
		}
		if (strings.HasPrefix(op, "users.") || strings.HasPrefix(op, "audit.") || strings.HasPrefix(op, "settings.")) && u.Role != store.RoleAdmin {
			return deny(403, "forbidden")
		}
		if minRole := InventoryRole(op); minRole != "" {
			if rank(u.Role) < rank(minRole) {
				return deny(403, "forbidden")
			}
			if op == "servers.forget" || op == "servers.hostkey" || op == "servers.hostkey.accept" || op == "servers.access.verify" || op == factsOp || op == serviceProofOp || op == candidateProofOp || serviceKeyOp(op) {
				if e := a.requireStep(); e != nil {
					return e
				}
			}
		}
		if act == nil {
			return nil
		}
		return act(t, a)
	})
	if err == nil && retired {
		return deny(401, "unauthenticated")
	}
	return err
}
func (a access) requireStep() error {
	if (!a.u.TOTPEnabled && (a.u.AuthSource != "oidc" || !a.p.trustIDP)) || !a.now.Before(a.s.StepUpUntil) {
		return deny(403, "step_up_required")
	}
	return nil
}
func (s *Service) Protected(ctx context.Context, raw, op string, input func() (Input, error)) (Result, error) {
	var result Result
	var rejected error
	// Check anonymous/forbidden requests without consuming their client-provided
	// input. Do not retain any SQLite transaction while the input is being read.
	if e := s.authorized(ctx, raw, op, nil); e != nil {
		return result, e
	}
	in, inputErr := input()
	e := s.authorized(ctx, raw, op, func(t *store.AuthTx, a access) error {
		if serviceKeyOp(op) {
			if id, ok := validate.ParseID(in.ID); ok {
				exists, e := t.InventoryCardExists(id)
				if e != nil {
					return e
				}
				if exists {
					markKnownServiceKeyTarget(ctx, id, op)
				}
			}
		}
		if inputErr != nil {
			return inputErr
		}
		if e := t.TouchSession(a.s.ID, a.now); e != nil {
			return e
		}
		var e error
		// An existing session must not provide unlimited guesses at a password
		// or second factor. All sessions of this account share this short window.
		sensitive := op == "step" || op == "password" || op == "enable"
		scope := digest("factor-attempts:" + strconv.FormatInt(a.u.ID, 10))
		var window store.PreSession
		if sensitive {
			w, ok, err := t.GetPre(scope)
			if err != nil {
				return err
			}
			window = w
			if !ok || window.Expires <= a.now.Unix() {
				window = store.PreSession{UserID: a.u.ID, Expires: a.now.Add(5 * time.Minute).Unix()}
			}
			if window.Attempts >= 5 {
				return &Fault{Status: 429, Code: "rate_limited", RetryAfter: int(window.Expires - a.now.Unix())}
			}
		}
		result, e = s.perform(t, a, op, in)
		if e == nil {
			if len(result.inventoryTargets) != 0 {
				for _, id := range result.inventoryTargets {
					if e = s.event(t, withTarget(ctx, "server", id), "", "ok", 0); e != nil {
						break
					}
				}
			} else {
				e = s.event(t, withTarget(withUserTarget(ctx, result.targetUserID), "", result.inventoryTarget), "", "ok", 0)
			}
		}
		if sensitive {
			if e == nil {
				return t.DeletePre(scope)
			}
			var f *Fault
			if errors.As(e, &f) && f.Status == 401 {
				rejected = e
				window.Attempts++
				return t.PutPre(scope, window)
			}
		}
		return e
	})
	if e == nil {
		e = rejected
	}
	if e != nil {
		return Result{}, e
	}
	return result, nil
}
func (s *Service) perform(t *store.AuthTx, a access, op string, in Input) (Result, error) {
	var out Result
	u := a.u
	if serviceKeyOp(op) {
		return s.serviceKey(t, a, op, in)
	}
	if InventoryRole(op) != "" {
		return s.inventory(t, a, op, in)
	}
	switch op {
	case "me":
		out.Data = map[string]any{"user": u.UserView, "policies": a.p, "needs_enrollment": needsEnrollment(u, a.p), "step_up_until": a.s.StepUpUntil}
		return out, nil
	case "settings.get", "settings.patch", "settings.oidc.get", "settings.oidc.put":
		return s.settings(t, a, op, in)
	case "audit.list", "audit.verify":
		return s.auditRead(t, a, op, in)
	case "tokens.list", "tokens.create", "tokens.delete":
		return s.tokens(t, a, op, in)
	case "logout":
		_, e := t.DeleteSession(a.s.ID, u.ID)
		out.Clear = true
		return out, e
	case "step":
		if valid, _ := verifyPassword(in.Password, u.PasswordHash); !valid {
			return out, deny(401, "invalid_credentials")
		}
		if e := s.factor(t, u, in.Code, a.now); e != nil {
			return out, e
		}
		until := a.now.Add(5 * time.Minute)
		out.Data = map[string]time.Time{"step_up_until": until}
		return out, t.SetStepUp(a.s.ID, until)
	case "profile":
		in.Role = nil
		in.Disabled = nil
		changed, e := update(t, u, in, a.now)
		out.Data = changed.UserView
		return out, e
	case "password":
		if valid, _ := verifyPassword(in.Password, u.PasswordHash); !valid {
			return out, deny(401, "invalid_credentials")
		}
		if c := validate.Password(in.NewPassword, u.Username); c != "" {
			return out, validation(c, "new_password")
		}
		if in.NewPassword == in.Password {
			return out, validation("password_unchanged", "new_password")
		}
		if e := t.InvalidatePre(u.ID); e != nil {
			return out, e
		}
		return out, t.SetPassword(u.ID, hashPassword(in.NewPassword, policy), false, a.s.ID, a.now)
	case "enroll":
		if u.TOTPEnabled {
			return out, deny(409, "conflict_state")
		}
		seed := secrets.New([]byte(b32.EncodeToString(random(20))))
		defer seed.Wipe()
		enc, e := secrets.Seal(s.key, seedPurpose, u.ID, seed)
		if e != nil {
			return out, e
		}
		qr, e := enrollment(u.Username, string(seed.Reveal()))
		if e != nil {
			return out, e
		}
		out.Data = qr
		return out, t.SetSeed(u.ID, enc, false, -1)
	case "enable":
		if u.TOTPEnabled || u.SecretEnc == "" {
			return out, deny(409, "conflict_state")
		}
		seed, e := secrets.Open(s.key, seedPurpose, u.ID, u.SecretEnc)
		if e != nil {
			return out, e
		}
		defer seed.Wipe()
		step, ok := matchTOTP(string(seed.Reveal()), in.Code, a.now)
		if !ok {
			return out, deny(401, "totp_invalid")
		}
		if e = t.SetSeed(u.ID, u.SecretEnc, true, step); e != nil {
			return out, e
		}
		if e = t.DeleteSessionsByUser(u.ID, ""); e != nil {
			return out, e
		}
		codes, e := s.recovery(t, u.ID)
		if e != nil {
			return out, e
		}
		u.TOTPEnabled = true
		// Completing enrollment finishes the OIDC login. Changing the provider
		// invalidates its sessions in the same transaction, so this session is
		// bound to the current issuer configuration.
		if u.AuthSource == "oidc" {
			st, err := readOIDC(t)
			if err != nil {
				return out, err
			}
			if err = recordVerified(t, st, u); err != nil {
				return out, err
			}
		}
		out, e = issue(t, u, a.p, Client{IP: a.s.IP, Agent: a.s.UserAgent}, a.now)
		out.Data = map[string][]string{"recovery_codes": codes}
		return out, e
	case "disable", "recovery":
		if e := a.requireStep(); e != nil {
			return out, e
		}
		if op == "disable" {
			out.Clear = true
			return out, resetFactor(t, u.ID)
		}
		codes, e := s.recovery(t, u.ID)
		out.Data = map[string][]string{"recovery_codes": codes}
		return out, e
	case "sessions":
		list, e := t.ListSessions(u.ID, a.s.ID, time.Minute*time.Duration(a.p.Idle), time.Hour*time.Duration(a.p.Absolute), a.now)
		if e != nil {
			return out, e
		}
		n := len(list)
		start := min(in.Page.Offset, n)
		out.Data = map[string]any{"items": list[start:min(n, start+in.Page.Limit)], "total": n}
		return out, nil
	case "end-session":
		ok, e := t.DeleteSession(in.ID, u.ID)
		if e == nil && !ok {
			return out, deny(404, "not_found")
		}
		out.Clear = in.ID == a.s.ID
		return out, e
	default:
		return s.users(t, a, op, in)
	}
}
func resetFactor(t *store.AuthTx, id int64) error {
	if e := t.SetSeed(id, "", false, -1); e != nil {
		return e
	}
	if e := t.ReplaceRecoveryCodes(id, nil); e != nil {
		return e
	}
	if e := t.InvalidatePre(id); e != nil {
		return e
	}
	return t.DeleteSessionsByUser(id, "")
}
func optional(v *string, fallback string) string {
	if v != nil {
		return *v
	}
	return fallback
}
func roleValue(v string) (store.Role, error) {
	switch store.Role(v) {
	case store.RoleViewer, store.RoleOperator, store.RoleAdmin:
		return store.Role(v), nil
	default:
		return "", validation("role_invalid", "role")
	}
}
func profile(u store.UserView, in Input) (validate.UserInput, error) {
	p, c := validate.User(validate.UserInput{Username: u.Username, DisplayName: optional(in.DisplayName, u.DisplayName), Email: optional(in.Email, u.Email), Locale: optional(in.Locale, u.Locale), Theme: optional(in.Theme, u.Theme), Timezone: optional(in.Timezone, u.Timezone)})
	if c != "" {
		field := strings.Split(string(c), "_")
		field = field[:len(field)-1]
		for len(field) > 0 && (field[len(field)-1] == "too" || field[len(field)-1] == "of" || field[len(field)-1] == "out") {
			field = field[:len(field)-1]
		}
		return p, validation(c, strings.Join(field, "_"))
	}
	return p, nil
}
func update(t *store.AuthTx, u store.User, in Input, now time.Time) (store.User, error) {
	p, e := profile(u.UserView, in)
	if e != nil {
		return store.User{}, e
	}
	r, e := roleValue(optional(in.Role, string(u.Role)))
	if e != nil {
		return store.User{}, e
	}
	disabled := u.Disabled
	if in.Disabled != nil {
		disabled = *in.Disabled
	}
	out, _, e := t.UpdateUser(u, p, r, disabled, now)
	return out, e
}
func (s *Service) users(t *store.AuthTx, a access, op string, in Input) (Result, error) {
	var out Result
	if a.u.Role != store.RoleAdmin {
		return out, deny(403, "forbidden")
	}
	switch op {
	case "users.list":
		list, n, e := t.ListUsers(in.Page)
		out.Data = map[string]any{"items": list, "total": n}
		return out, e
	case "users.create":
		if e := a.requireStep(); e != nil {
			return out, e
		}
		return create(t, in, a.now)
	}
	id, valid := validate.ParseID(in.ID)
	if !valid {
		return out, deny(404, "not_found")
	}
	u, found, e := t.GetUser(id)
	if e != nil {
		return out, e
	}
	if !found {
		return out, deny(404, "not_found")
	}
	switch op {
	case "users.get":
		out.Data = u.UserView
		return out, nil
	case "users.patch":
		if (in.Role != nil && *in.Role != string(u.Role)) || (in.Disabled != nil && *in.Disabled != u.Disabled) {
			if e := a.requireStep(); e != nil {
				return out, e
			}
		}
		v, e := update(t, u, in, a.now)
		out.Data = v.UserView
		return out, e
	case "users.unlock":
		return out, t.ResetLoginFailures(id)
	case "users.delete", "users.reset", "users.factor":
		if e := a.requireStep(); e != nil {
			return out, e
		}
		if op == "users.delete" {
			_, e = t.DeleteUser(u)
			return out, e
		}
		if op == "users.factor" {
			return out, resetFactor(t, id)
		}
		return resetPassword(t, u, in.Password, a.now)
	default:
		return out, deny(404, "not_found")
	}
}
func create(t *store.AuthTx, in Input, now time.Time) (Result, error) {
	var out Result
	u := store.UserView{Username: in.Username, Locale: "ru", Theme: "system", Timezone: "UTC"}
	p, e := profile(u, in)
	if e != nil {
		return out, e
	}
	r, e := roleValue(optional(in.Role, "viewer"))
	if e != nil {
		return out, e
	}
	pw := in.Password
	if pw == "" {
		pw = token()
	}
	if c := validate.Password(pw, p.Username); c != "" {
		return out, validation(c, "password")
	}
	user, e := t.CreateUser(store.NewUser{Profile: p, Role: r, Hash: hashPassword(pw, policy), Temporary: true}, now)
	if e != nil {
		return out, e
	}
	out.targetUserID = user.ID
	out.TemporaryPassword = pw
	out.Data = map[string]any{"user": user.UserView, "temporary_password": pw}
	return out, nil
}
func resetPassword(t *store.AuthTx, u store.User, pw string, now time.Time) (Result, error) {
	var out Result
	if u.AuthSource != "local" {
		return out, deny(409, "conflict_state")
	}
	if pw == "" {
		pw = token()
	}
	if c := validate.Password(pw, u.Username); c != "" {
		return out, validation(c, "password")
	}
	if e := t.InvalidatePre(u.ID); e != nil {
		return out, e
	}
	out.TemporaryPassword = pw
	out.Data = map[string]string{"temporary_password": pw}
	return out, t.SetPassword(u.ID, hashPassword(pw, policy), true, "", now)
}

// LocalAdmin is not exposed as an HTTP operation. The CLI must authenticate the
// held private data directory and master key before constructing this service.
func (s *Service) LocalAdmin(ctx context.Context, op, name string) (Result, error) {
	var out Result
	if op == "mfa-enrollment" {
		if name != "optional" && name != "required" {
			return out, validation("setting_invalid", "mode")
		}
		ctx = LocalAuditContext(ctx, op+"-"+name)
		return out, s.db.AuthTransaction(ctx, func(t *store.AuthTx) error {
			n, err := t.CountActiveAdmins()
			if err != nil {
				return err
			}
			if n == 0 {
				return deny(409, "conflict_state")
			}
			if _, err = t.SetMFAEnrollment(name == "required"); err != nil {
				return err
			}
			return s.event(t, ctx, "", "ok", 0)
		})
	}
	if op == "enable-local-login" && name == "" {
		return out, s.db.AuthTransaction(ctx, func(t *store.AuthTx) error {
			if e := t.SetSettingJSON("auth.local_login_enabled", json.RawMessage("true")); e != nil {
				return e
			}
			return s.event(t, ctx, "admin.enable_local_login", "ok", 0)
		})
	}
	name, c := validate.Username(name)
	if c != "" {
		return out, validation(c, "username")
	}
	e := s.db.AuthTransaction(ctx, func(t *store.AuthTx) error {
		now := s.now().UTC()
		if op == "create" {
			r := "admin"
			var e error
			out, e = create(t, Input{Username: name, Role: &r}, now)
			if e != nil {
				return e
			}
			if e = t.SetMeta("setup_active", ""); e != nil {
				return e
			}
			return s.event(t, withUserTarget(ctx, out.targetUserID), "", "ok", 0)
		}
		u, ok, e := t.GetUserByUsername(name)
		if e != nil {
			return e
		}
		if !ok {
			return deny(404, "not_found")
		}
		switch op {
		case "enable-local-login":
			if u.AuthSource != "local" || u.Disabled || u.Role != store.RoleAdmin {
				return deny(409, "conflict_state")
			}
			e = t.SetSettingJSON("auth.local_login_enabled", json.RawMessage("true"))
		case "reset-password":
			out, e = resetPassword(t, u, "", now)
		case "unlock":
			e = t.ResetLoginFailures(u.ID)
		case "disable-2fa":
			e = resetFactor(t, u.ID)
		default:
			return deny(404, "not_found")
		}
		if e != nil {
			return e
		}
		return s.event(t, withUserTarget(ctx, u.ID), "", "ok", 0)
	})
	return out, e
}
