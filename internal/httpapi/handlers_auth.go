package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"servox/internal/auth"
	"servox/internal/store"
	"slices"
	"strconv"
	"strings"
)

type route struct{ method, path, op, fields string }

var authRoutes = slices.Concat(setupRoutes, loginRoutes, meRoutes, usersRoutes)

var loginRoutes = []route{
	{"POST", "auth/login", "login", "username password"}, {"POST", "auth/totp", "totp", "code"}, {"POST", "auth/logout", "logout", ""}, {"GET", "auth/me", "me", ""}, {"POST", "auth/step-up", "step", "password code"},
}

func matchRoute(path, method string) (route, string, bool) {
	path, ok := strings.CutPrefix(path, "/api/v1/")
	if !ok {
		return route{}, "", false
	}
	parts := strings.Split(path, "/")
	known := false
	for _, r := range authRoutes {
		pattern := strings.Split(r.path, "/")
		if len(parts) != len(pattern) {
			continue
		}
		match, id := true, ""
		for i, p := range pattern {
			if p == "{id}" && parts[i] != "" {
				id = parts[i]
			} else if parts[i] != p {
				match = false
				break
			}
		}
		if match {
			known = true
			if r.method == method {
				return r, id, true
			}
		}
	}
	return route{}, "", known
}
func cookieName(base string, secure bool) string {
	if secure {
		return "__Host-" + base
	}
	return base
}
func accessCookie(w http.ResponseWriter, base, value string, secure, clear bool) {
	path := "/"
	age := 0
	if base == "servox_pre" {
		age = 300
		if !secure {
			path = "/api/v1/auth"
		}
	}
	if clear {
		age = -1
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName(base, secure), Value: value, Path: path, HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode, MaxAge: age}) // #nosec G124 -- Secure on every TLS request; the documented loopback HTTP mode cannot store Secure cookies.
}
func readCookie(r *http.Request, base string, secure bool) string {
	cs := r.CookiesNamed(cookieName(base, secure))
	if len(cs) != 1 {
		return ""
	}
	return cs[0].Value
}
func secureRequest(r *http.Request, o Options) bool {
	if r.TLS != nil || strings.HasPrefix(o.BaseURL, "https://") {
		return true
	}
	claims := r.Header.Values("X-Forwarded-Proto")
	return o.BehindProxy && trustedPeer(r.RemoteAddr, o.TrustedProxies) && len(claims) == 1 && strings.EqualFold(claims[0], "https")
}
func requestIP(r *http.Request, o Options) string {
	peer, e := netip.ParseAddrPort(r.RemoteAddr)
	if e != nil {
		return "unknown"
	}
	ip := peer.Addr().Unmap()
	if !o.BehindProxy || !trustedPeer(r.RemoteAddr, o.TrustedProxies) {
		return ip.String()
	}
	chain := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(chain) - 1; i >= 0; i-- {
		hop, e := netip.ParseAddr(strings.TrimSpace(chain[i]))
		if e != nil {
			return peer.Addr().Unmap().String()
		}
		ip = hop.Unmap()
		if !trustedPeer(netip.AddrPortFrom(ip, 0).String(), o.TrustedProxies) {
			break
		}
	}
	return ip.String()
}
func readInput(r *http.Request, rt route, id string) (auth.Input, error) {
	in := auth.Input{ID: id, Page: store.Page{Limit: 50}}
	if rt.op == "sessions" || rt.op == "users.list" {
		for _, v := range []struct {
			key      string
			min, max int
			dst      *int
		}{{"limit", 1, 200, &in.Page.Limit}, {"offset", 0, 2147483647, &in.Page.Offset}} {
			if raw := r.URL.Query().Get(v.key); raw != "" {
				n, e := strconv.Atoi(raw)
				if e != nil || n < v.min || n > v.max {
					return in, &auth.Fault{Status: 400, Code: v.key + "_out_of_range", Field: v.key}
				}
				*v.dst = n
			}
		}
	}
	if r.Body == nil || r.Body == http.NoBody {
		return in, nil
	}
	bad := &auth.Fault{Status: 400, Code: "invalid_json"}
	// MaxBytesReader is installed by the middleware. Materialize the bounded
	// input before the final authorization transaction, including known lengths.
	data, err := io.ReadAll(r.Body)
	if err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			return in, &auth.Fault{Status: 413, Code: "body_too_large"}
		}
		return in, bad
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, e := dec.Token()
	if errors.Is(e, io.EOF) {
		return in, nil
	}
	if e != nil || tok != json.Delim('{') {
		return in, bad
	}
	fields := " " + rt.fields + " "
	seen := map[string]bool{}
	for dec.More() {
		raw, e := dec.Token()
		field, ok := raw.(string)
		if e != nil || !ok || !strings.Contains(fields, " "+field+" ") || field == "" || strings.ContainsAny(field, " \t\r\n") || seen[field] {
			return in, bad
		}
		seen[field] = true
		var value json.RawMessage
		if e = dec.Decode(&value); e != nil {
			return in, bad
		}
		if field == "disabled" {
			v := string(value)
			if v != "true" && v != "false" {
				return in, bad
			}
			b := v == "true"
			in.Disabled = &b
			continue
		}
		var str *string
		if e := json.Unmarshal(value, &str); e != nil || str == nil {
			return in, &auth.Fault{Status: 400, Code: "invalid_json", Field: field}
		}
		val := *str
		switch field {
		case "token":
			in.Token = val
		case "username":
			in.Username = val
		case "password":
			in.Password = val
		case "new_password":
			in.NewPassword = val
		case "code":
			in.Code = val
		case "role":
			in.Role = &val
		case "display_name":
			in.DisplayName = &val
		case "email":
			in.Email = &val
		case "locale":
			in.Locale = &val
		case "timezone":
			in.Timezone = &val
		case "theme":
			in.Theme = &val
		}
	}
	if tok, e = dec.Token(); e != nil || tok != json.Delim('}') {
		return in, bad
	}
	if _, e = dec.Token(); !errors.Is(e, io.EOF) {
		return in, bad
	}
	return in, nil
}
func securityLog(o Options, op string, success bool, r *http.Request) {
	log := o.Log
	if log == nil {
		log = slog.Default()
	}
	id, _ := r.Context().Value(requestKey{}).(string)
	log.Info("authentication event", "action", op, "success", success, "request_id", id)
}
func (o Options) authHandler(w http.ResponseWriter, r *http.Request) bool {
	if o.Auth == nil {
		return false
	}
	rt, id, known := matchRoute(r.URL.Path, r.Method)
	if !known {
		return false
	}
	if rt.op == "" {
		writeError(w, r, 405, "forbidden")
		return true
	}
	var result auth.Result
	var e error
	ctx := r.Context()
	s := o.Auth
	secure := secureRequest(r, o)
	input := func() (auth.Input, error) { return readInput(r, rt, id) }
	client := auth.Client{IP: requestIP(r, o), Agent: r.UserAgent()}
	switch rt.op {
	case "status":
		var b bool
		b, e = s.NeedsSetup(ctx)
		result.Data = map[string]bool{"needs_setup": b}
	case "setup", "login", "totp":
		var in auth.Input
		in, e = input()
		if e == nil {
			switch rt.op {
			case "setup":
				result, e = s.Setup(ctx, in.Token, in.Username, in.Password)
			case "login":
				result, e = s.Login(ctx, client, in.Username, in.Password)
			case "totp":
				result, e = s.Second(ctx, client, readCookie(r, "servox_pre", secure), in.Code)
			}
		}
	default:
		result, e = s.Protected(ctx, readCookie(r, "servox_session", secure), rt.op, input)
	}
	if r.Method != "GET" || e != nil {
		securityLog(o, rt.op, e == nil, r)
	}
	if e != nil {
		f := auth.MapError(e)
		if f.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(f.RetryAfter))
		}
		writeFieldError(w, r, f.Status, f.Code, f.Field)
		return true
	}
	if result.Clear {
		accessCookie(w, "servox_session", "", secure, true)
		accessCookie(w, "servox_pre", "", secure, true)
	}
	if result.Pre != "" {
		accessCookie(w, "servox_pre", result.Pre, secure, false)
		accessCookie(w, "servox_session", "", secure, true)
	}
	if result.Session != "" {
		accessCookie(w, "servox_session", result.Session, secure, false)
		accessCookie(w, "servox_pre", "", secure, true)
	}
	if result.Data == nil {
		w.WriteHeader(http.StatusNoContent)
	} else {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if rt.op == "setup" || rt.op == "users.create" {
			w.WriteHeader(201)
		}
		_ = json.NewEncoder(w).Encode(result.Data)
	}
	return true
}
