package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"servox/internal/audit"
	"servox/internal/auth"
	"servox/internal/store"
	"servox/internal/validate"
	"strconv"
	"strings"
)

var identityRoutes = []route{
	{"GET", "auth/oidc/start", "oidc.start", "", ""}, {"GET", "auth/oidc/callback", "oidc.callback", "", "auth.oidc"},
	{"GET", "settings", "settings.get", "", ""}, {"PATCH", "settings", "settings.patch", auth.SettingsFields, "settings.update"}, {"GET", "settings/oidc", "settings.oidc.get", "", ""}, {"PUT", "settings/oidc", "settings.oidc.put", auth.OIDCFields, "oidc.configure"}, {"POST", "settings/oidc/test", "settings.oidc.test", "", "oidc.test"},
	{"GET", "audit", "audit.list", "", ""}, {"GET", "audit/verify", "audit.verify", "", ""},
	{"GET", "tokens", "tokens.list", "", ""}, {"POST", "tokens", "tokens.create", "name role ip_allowlist expires_at", "token.create"}, {"DELETE", "tokens/{id}", "tokens.delete", "", "token.revoke"},
}

func identityRoute(op string) bool {
	return strings.HasPrefix(op, "audit.") || strings.HasPrefix(op, "tokens.") || strings.HasPrefix(op, "settings.")
}
func badField(key string) error { return &auth.Fault{Status: 400, Code: "invalid_json", Field: key} }
func objectInput(r io.Reader, fields string) (_ map[string]json.RawMessage, err error) {
	m := map[string]json.RawMessage{}
	defer func() {
		if err != nil {
			for _, raw := range m {
				clear(raw)
			}
		}
	}()

	if r == nil {
		return m, nil
	}
	d := json.NewDecoder(r)
	tok, e := d.Token()
	if errors.Is(e, io.EOF) {
		return m, nil
	}
	if e != nil {
		return nil, parseError(e)
	}
	if tok != json.Delim('{') {
		return nil, badField("")
	}
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return nil, parseError(e)
		}
		s, ok := key.(string)
		if !ok || s == "" || strings.ContainsAny(s, " \t\r\n") || !strings.Contains(" "+fields+" ", " "+s+" ") || m[s] != nil {
			return nil, badField("")
		}
		var v json.RawMessage
		if e = d.Decode(&v); e != nil {
			return nil, parseError(e)
		}
		m[s] = v
	}
	// Decoder enforces matching delimiters; after More returns false inside
	// this object, only the matching brace can be consumed without an error.
	if _, e = d.Token(); e != nil {
		return nil, parseError(e)
	}
	if _, e = d.Token(); !errors.Is(e, io.EOF) {
		return nil, parseError(e)
	}
	return m, nil
}
func parseError(e error) error {
	var lim *http.MaxBytesError
	if errors.As(e, &lim) {
		return &auth.Fault{Status: 413, Code: "body_too_large"}
	}
	return badField("")
}
func identityInput(r *http.Request, rt route, id string) (auth.Input, error) {
	in := auth.Input{ID: id, Page: store.Page{Limit: 50}}
	q := r.URL.Query()
	for _, x := range []struct {
		k      string
		dst    *int
		lo, hi int
	}{{"limit", &in.Page.Limit, 1, 200}, {"offset", &in.Page.Offset, 0, 2147483647}} {
		if s := q.Get(x.k); s != "" {
			v, e := strconv.Atoi(s)
			if e != nil || v < x.lo || v > x.hi {
				return in, &auth.Fault{Status: 400, Code: x.k + "_out_of_range", Field: x.k}
			}
			*x.dst = v
		}
	}
	if rt.op == "audit.list" {
		f := audit.Filter{Action: q.Get("action"), Actor: q.Get("actor"), Result: q.Get("result"), From: q.Get("from"), To: q.Get("to")}
		if len(f.Action) > 128 || len(f.Actor) > 128 {
			return in, badField("")
		}
		switch f.Result {
		case "", "ok", "denied", "error":
		default:
			return in, badField("result")
		}
		if s := q.Get("server"); s != "" {
			v, ok := validate.ParseID(s)
			if !ok {
				return in, badField("server")
			}
			f.Server = v
		}
		for _, x := range []struct {
			k string
			v *string
		}{{"from", &f.From}, {"to", &f.To}} {
			if *x.v != "" {
				v, e := audit.Time(*x.v)
				if e != nil {
					return in, badField(x.k)
				}
				*x.v = v
			}
		}
		if f.From != "" && f.To != "" && f.From > f.To {
			return in, badField("from")
		}
		in.Filter = f
	}
	m, e := objectInput(r.Body, rt.fields)
	in.Identity = m
	return in, e
}
