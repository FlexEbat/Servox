package auth

import (
	"context"
	"net/netip"
	"servox/internal/audit"
	"servox/internal/store"
	"servox/internal/validate"
	"strings"
	"time"
)

func LocalAuditContext(ctx context.Context, op string) context.Context {
	ctx = AuditContext(ctx, "admin."+strings.ReplaceAll(op, "-", "_"), "", "")
	markActor(ctx, "system", 0, "cli")
	return ctx
}

type eventKey struct{}
type eventInfo struct {
	enabled           bool
	record            audit.Record
	hostKeyIntent     bool
	terminalCommitted bool
}

func AuditContext(ctx context.Context, action, id, remote string) context.Context {
	ip, e := netip.ParseAddr(remote)
	addr := ""
	if e == nil {
		addr = ip.Unmap().String()
	}
	num, _ := validate.ParseID(id)
	kind, _, _ := strings.Cut(action, ".")
	r := audit.Record{Action: action, EntityType: kind, EntityID: num, ActorType: "anonymous", IP: addr}
	if kind == "server" {
		r.ServerID = num
	}
	return context.WithValue(ctx, eventKey{}, &eventInfo{enabled: action != "", record: r})
}
func markActor(ctx context.Context, typ string, id int64, name string) {
	if v, ok := ctx.Value(eventKey{}).(*eventInfo); ok {
		v.record.ActorType = typ
		v.record.ActorID = id
		v.record.ActorName = name
	}
}
func withUserTarget(ctx context.Context, id int64) context.Context {
	return withTarget(ctx, "user", id)
}
func withTarget(ctx context.Context, kind string, id int64) context.Context {
	v, ok := ctx.Value(eventKey{}).(*eventInfo)
	if !ok || id == 0 {
		return ctx
	}
	// Do not attach a potentially rolled-back ID to the surrounding request:
	// an independent failure event must never name an uncommitted account.
	info := *v
	if kind != "" {
		info.record.EntityType = kind
	}
	if info.record.EntityType == "server" {
		info.record.ServerID = id
	}
	info.record.EntityID = id
	return context.WithValue(ctx, eventKey{}, &info)
}

func (s *Service) recordRoleChange(t *store.AuthTx, ctx context.Context, u store.User, old store.Role) error {
	r := audit.Record{
		Action: "user.role_changed", Result: "ok", At: stampTime(s.now()),
		ActorType: "user", ActorID: u.ID, ActorName: u.Username, EntityType: "user", EntityID: u.ID,
		Details: audit.Details{OldRole: string(old), NewRole: string(u.Role)},
	}
	if v, ok := ctx.Value(eventKey{}).(*eventInfo); ok {
		r.IP = v.record.IP
	}
	_, e := t.AppendAudit(r)
	return e
}

func (s *Service) event(t *store.AuthTx, ctx context.Context, override, result string, status int) error {
	v, ok := ctx.Value(eventKey{}).(*eventInfo)
	if !ok || (!v.enabled && result == "ok") {
		return nil
	}
	r := v.record
	if override != "" {
		r.Action = override
	}
	if r.Action == "" {
		r.Action = "access.denied"
	}
	r.At = stampTime(s.now())
	r.Result = result
	r.Details = audit.Details{Status: status}
	_, e := t.AppendAudit(r)
	return e
}

// Only a SELECT of an already committed, authorized card can bind this
// request's terminal audit to the server. Never attach a speculative new ID.
func markKnownHostKeyTarget(ctx context.Context, id int64, intentCommitted bool) {
	if v, ok := ctx.Value(eventKey{}).(*eventInfo); ok && (v.record.Action == "server.hostkey_check" || v.record.Action == "server.hostkey_accept" || v.record.Action == "server.access_verify" || v.record.Action == "server.facts_inspect" || v.record.Action == "server.service_key_verify" || v.record.Action == "server.service_key_candidate_verify") {
		v.record.EntityID = id
		v.record.ServerID = id
		v.hostKeyIntent = intentCommitted
	}
}

// The protected service-key dispatcher calls this only after a fully
// authorized SELECT of an already committed card. GET remains unaudited on
// success; the fixed read action identifies a known failed GET.
func markKnownServiceKeyTarget(ctx context.Context, id int64, op string) {
	if v, ok := ctx.Value(eventKey{}).(*eventInfo); ok {
		v.record.EntityType = "server"
		v.record.EntityID = id
		v.record.ServerID = id
		action := strings.TrimPrefix(op, "servers.service-key.")
		if action == "get" {
			action = "read"
		} else if action == "candidate_get" {
			action = "candidate_read"
		}
		v.record.Action = "server.service_key_" + action
	}
}

// Mark only after the transaction containing both the state change and its
// terminal event has committed. The middleware must not append it twice.
func markTerminalAuditCommitted(ctx context.Context) {
	if v, ok := ctx.Value(eventKey{}).(*eventInfo); ok && v.hostKeyIntent {
		v.terminalCommitted = true
	}
}
func (s *Service) FailedAudit(ctx context.Context, status int) error {
	if v, ok := ctx.Value(eventKey{}).(*eventInfo); ok && v.terminalCommitted {
		return nil
	}
	// Preserve the terminal event for a committed inspection intent even when
	// the caller disconnected. Only this bounded audit write may outlive the
	// request; the actual inspection and all authorization use its context.
	if v, ok := ctx.Value(eventKey{}).(*eventInfo); ok && v.hostKeyIntent {
		switch ctx.Err() {
		case context.Canceled:
			status = 499
		case context.DeadlineExceeded:
			status = 504
		}
		detached, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		ctx = detached
	}
	result := "error"
	if status == 401 || status == 403 || status == 429 {
		result = "denied"
	}
	action := ""
	if v, ok := ctx.Value(eventKey{}).(*eventInfo); ok && (v.record.Action == "auth.login" || v.record.Action == "auth.totp" || v.record.Action == "auth.oidc") {
		action = "auth.login_failed"
	}
	return s.db.AuthTransaction(ctx, func(t *store.AuthTx) error { return s.event(t, ctx, action, result, status) })
}
func (s *Service) auditRead(t *store.AuthTx, a access, op string, in Input) (Result, error) {
	var out Result
	if a.u.Role != store.RoleAdmin {
		return out, deny(403, "forbidden")
	}
	if op == "audit.verify" {
		v, e := t.VerifyAuditChain()
		out.Data = v
		return out, e
	}
	v, n, e := t.ListAudit(in.Filter, in.Page)
	out.Data = map[string]any{"items": v, "total": n}
	return out, e
}
