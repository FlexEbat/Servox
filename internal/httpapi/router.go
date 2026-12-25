// Package httpapi serves the public application shell and HTTP API.
package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"path"
	"servox/internal/auth"
	"servox/internal/config"
	"strings"
	"time"
)

type requestKey struct{}
type Options struct {
	Auth           *auth.Service
	Assets         fs.FS
	BehindProxy    bool
	TrustedProxies []netip.Prefix
	BaseURL        string
	MaxBodyBytes   int64
	Log            *slog.Logger
}

func New(o Options) http.Handler {
	return middleware(o, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/healthz" {
			w.Header().Set("Cache-Control", "no-store")
			if !readMethod(r.Method) {
				w.Header().Set("Allow", "GET, HEAD")
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		if o.authHandler(w, r) {
			return
		}
		if p == "/api" || strings.HasPrefix(p, "/api/") || p == "/readyz" || p == "/version" || p == "/metrics" {
			writeError(w, r, http.StatusNotFound, "not_found")
			return
		}
		if !readMethod(r.Method) {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimSuffix(strings.TrimPrefix(p, "/"), "/")
		if name == "" {
			name = "index.html"
		}
		if !fs.ValidPath(name) || strings.ContainsAny(name, "\\\x00") || strings.HasPrefix(name, ".") || strings.Contains(name, "/.") {
			writeError(w, r, 404, "not_found")
			return
		}
		// Unknown routes without a dot are client-side navigation; never send HTML for
		// an unbuilt asset or an unknown API route.
		data, err := fs.ReadFile(o.Assets, name)
		if err != nil && !strings.Contains(name, ".") {
			name = "index.html"
			data, err = fs.ReadFile(o.Assets, name)
		}
		if err != nil {
			writeError(w, r, http.StatusNotFound, "not_found")
			return
		}
		if contentType := mime.TypeByExtension(path.Ext(name)); contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		if name == "index.html" {
			// xterm's DOM renderer creates style elements for its cell metrics and palette.
			// Permit only a fresh style nonce handed to that renderer, never unsafe-inline.
			nonce := rand.Text()
			policy := w.Header().Get("Content-Security-Policy")
			w.Header().Set("Content-Security-Policy", strings.Replace(policy, "style-src 'self'", "style-src 'self' 'nonce-"+nonce+"'", 1))
			data = bytes.ReplaceAll(data, []byte("SERVOX_STYLE_NONCE"), []byte(nonce))
			w.Header().Set("Cache-Control", "no-store")
		} else if strings.HasPrefix(name, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
	}))
}

func readMethod(method string) bool { return method == http.MethodGet || method == http.MethodHead }

type apiFailure struct {
	Code  string `json:"code"`
	Field string `json:"field"`
}
type errorEnvelope struct {
	Error     apiFailure `json:"error"`
	RequestID string     `json:"request_id"`
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code string) {
	writeFieldError(w, r, status, code, "")
}
func writeFieldError(w http.ResponseWriter, r *http.Request, status int, code, field string) {
	id, _ := r.Context().Value(requestKey{}).(string)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorEnvelope{Error: apiFailure{Code: code, Field: field}, RequestID: id})
}

// JSON responses are committed only after the handler returns. A panic cannot
// leak a partial payload or prevent a 500. Immutable assets are served directly.
type pendingResponse struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (p *pendingResponse) Header() http.Header { return p.header }
func (p *pendingResponse) WriteHeader(s int) {
	if p.status == 0 {
		p.status = s
	}
}
func (p *pendingResponse) Write(b []byte) (int, error) {
	if p.status == 0 {
		p.status = http.StatusOK
	}
	return p.body.Write(b)
}
func (p *pendingResponse) commit(w http.ResponseWriter) {
	for k, vs := range p.header {
		w.Header()[k] = vs
	}
	status := p.status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if p.body.Len() > 0 {
		_, _ = p.body.WriteTo(w)
	}
}

func middleware(o Options, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			defer func(body io.Closer) { _ = body.Close() }(r.Body)
		}
		setHeaders(w.Header())
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		id := rand.Text()
		w.Header().Set("X-Request-ID", id)
		r = r.WithContext(context.WithValue(r.Context(), requestKey{}, id))
		rt, entity, known := matchRoute(r.URL.Path, r.Method)
		credentialInput := known && credentialOperation(rt.op)
		if credentialInput && r.ProtoMajor == 1 {
			// A denied or oversized HTTP/1 credential body must not be drained
			// for keep-alive. Prevent connection reuse, then expire the read
			// deadline before the deferred original body close. TLS/HTTP may
			// already have buffered wire data; this is not a network byte claim.
			w.Header().Set("Connection", "close")
			defer func() { _ = http.NewResponseController(w).SetReadDeadline(time.Now()) }()
		}
		auditOn := known && rt.op != "" && o.Auth != nil
		if auditOn {
			if rt.op == "servers.hostkey.accept" || credentialOperation(rt.op) || strings.HasPrefix(rt.op, "servers.service-key.") {
				entity = ""
			}
			r = r.WithContext(auth.AuditContext(r.Context(), rt.audit, entity, requestIP(r, o)))
		}
		fail := func(status int, code string) {
			if auditOn && o.Auth.FailedAudit(r.Context(), status) != nil {
				status = 500
				code = "internal_error"
			}
			writeError(w, r, status, code)
		}
		defer func() {
			if recover() != nil {
				logger := o.Log
				if logger == nil {
					logger = slog.Default()
				}
				logger.Error("handler panic", "request_id", id)
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusInternalServerError)
			}
		}()
		if !readMethod(r.Method) && r.Method != http.MethodOptions {
			if !allowedMutation(r, o) {
				fail(http.StatusForbidden, "forbidden")
				return
			}
		}
		bodyLimit := o.MaxBodyBytes
		if credentialInput {
			bodyLimit = min(bodyLimit, maxAccessBody)
		}
		if known && (rt.op == "servers.service-key.verify" || strings.HasPrefix(rt.op, "servers.service-key.candidate_")) {
			bodyLimit = min(bodyLimit, maxServiceProofBody)
		}
		if known && rt.op == "servers.maintenance.bulk" {
			bodyLimit = min(bodyLimit, maxBulkMaintenanceBody)
		}
		if r.ContentLength > bodyLimit {
			fail(http.StatusRequestEntityTooLarge, "body_too_large")
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)
			// Content-Length is absent for chunked requests. Check the same limit
			// even if the selected handler does not need to decode the body.
			if r.ContentLength < 0 && !credentialInput {
				data, err := io.ReadAll(r.Body)
				if err != nil {
					var large *http.MaxBytesError
					if errors.As(err, &large) {
						fail(http.StatusRequestEntityTooLarge, "body_too_large")
					} else {
						fail(http.StatusBadRequest, "invalid_json")
					}
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(data))
			}
		}
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") || !readMethod(r.Method) {
			reply := &pendingResponse{header: w.Header().Clone()}
			next.ServeHTTP(reply, r)
			if auditOn && reply.status >= 400 && o.Auth.FailedAudit(r.Context(), reply.status) != nil {
				writeError(w, r, 500, "internal_error")
				return
			}
			reply.commit(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// A bearer header never cancels cookie CSRF protection when cookies are also
// presented. An explicit public origin is authoritative. Otherwise only the
// direct TCP peer, never a forwarded client or host, can attest the scheme.
func allowedMutation(r *http.Request, o Options) bool {
	authorization := r.Header.Get("Authorization")
	bearer := strings.HasPrefix(authorization, "Bearer ") && strings.TrimSpace(strings.TrimPrefix(authorization, "Bearer ")) != ""
	rt, _, authRoute := matchRoute(r.URL.Path, r.Method)
	public := rt.op == "login" || rt.op == "totp" || rt.op == "setup" || rt.op == "status"
	if bearer && len(r.Cookies()) == 0 && (o.Auth == nil || !authRoute || !public) {
		return true
	}
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || origins[0] == "" || r.Header.Get("X-Servox-Request") != "1" {
		return false
	}
	want := o.BaseURL
	if want == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		if o.BehindProxy && trustedPeer(r.RemoteAddr, o.TrustedProxies) {
			claims := r.Header.Values("X-Forwarded-Proto")
			if len(claims) > 0 {
				if len(claims) != 1 {
					return false
				}
				switch strings.ToLower(claims[0]) {
				case "https":
					scheme = "https"
				case "http":
					if r.TLS != nil {
						return false
					}
					scheme = "http"
				default:
					return false
				}
			}
		}
		want = scheme + "://" + r.Host
	}
	expected, validExpected := config.CanonicalOrigin(want)
	actual, validActual := config.CanonicalOrigin(origins[0])
	return validExpected && validActual && actual == expected
}

func trustedPeer(remote string, prefixes []netip.Prefix) bool {
	peer, err := netip.ParseAddrPort(remote)
	if err != nil {
		return false
	}
	ip := peer.Addr()
	for _, p := range prefixes {
		if p.Contains(ip) || p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

// decodeStrict consumes exactly one JSON value through the request body limit.
func decodeStrict(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(dst)
	if err == nil {
		var extra json.RawMessage
		err = dec.Decode(&extra)
		if errors.Is(err, io.EOF) {
			return true
		}
	}
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		writeError(w, r, http.StatusRequestEntityTooLarge, "body_too_large")
	} else {
		writeError(w, r, http.StatusBadRequest, "invalid_json")
	}
	return false
}

func setHeaders(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; connect-src 'self'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
}
