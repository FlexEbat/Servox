package store

import (
	"context"
	"servox/internal/audit"
	"testing"
	"time"
)

func auditSample(t *testing.T, s *Store, n int) {
	t.Helper()
	for i := 1; i <= n; i++ {
		v := audit.Record{Action: "auth.login", ActorType: "user", ActorName: "demo", ActorID: 1, EntityType: "session", IP: "127.0.0.1", Result: "ok", At: time.Date(2030, 1, i, 0, 0, 0, 0, time.UTC).Format(time.RFC3339Nano)}
		row, e := s.AppendAudit(t.Context(), v)
		if e != nil || row.ID != int64(i) {
			t.Fatalf("append %d: id=%d error=%v", i, row.ID, e)
		}
	}
}
func TestS3_1AppendAuditIsTransactional(t *testing.T) {
	s := newStore(t)
	auditSample(t, s, 2)
	v, e := s.VerifyAuditChain(t.Context())
	if e != nil || !v.OK || v.OKThrough != 2 || v.FirstBroken != 0 {
		t.Fatal(v, e)
	}
	if _, e = s.main.Exec("CREATE TRIGGER reject_audit_tip BEFORE UPDATE ON meta WHEN NEW.key='audit.tip' BEGIN SELECT RAISE(ABORT,'synthetic'); END"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AppendAudit(t.Context(), audit.Record{ActorType: "system", Action: "auth.logout", Result: "ok", At: "2030-01-03T00:00:00Z"}); e == nil {
		t.Fatal("expected rollback")
	}
	v, e = s.VerifyAuditChain(t.Context())
	if e != nil || !v.OK || v.OKThrough != 2 {
		t.Fatal(v, e)
	}
}
func TestS3_4VerifySyntheticHistory(t *testing.T) {
	for _, tc := range []struct {
		name, sql string
		bad       int64
	}{{"change", "UPDATE audit_event SET action='auth.step' WHERE id=2", 2}, {"middle", "DELETE FROM audit_event WHERE id=2", 2}, {"tail", "DELETE FROM audit_event WHERE id=3", 3}, {"order", "UPDATE audit_event SET id=5 WHERE id=1", 1}, {"all", "DELETE FROM audit_event", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			auditSample(t, s, 3)
			if _, e := s.main.Exec(tc.sql); e != nil {
				t.Fatal(e)
			}
			v, e := s.VerifyAuditChain(t.Context())
			if e != nil || v.OK || v.FirstBroken != tc.bad {
				t.Fatal(v, e)
			}
			if e = s.PruneAudit(t.Context(), time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)); e == nil {
				t.Fatal("cannot trim an inconsistent history")
			}
		})
	}
	s := newStore(t)
	ctx := context.Background()
	auditSample(t, s, 3)
	for _, day := range []int{1, 3, 7} {
		if e := s.PruneAudit(ctx, time.Date(2030, 1, day, 0, 0, 0, 0, time.UTC)); e != nil {
			t.Fatal(e)
		}
		v, e := s.VerifyAuditChain(ctx)
		if e != nil || !v.OK || v.OKThrough != 3 {
			t.Fatal(v, e)
		}
	}
	r, e := s.AppendAudit(ctx, audit.Record{Action: "auth.login", ActorType: "anonymous", Result: "denied", At: "2030-01-08T00:00:00Z"})
	if e != nil || r.ID != 4 {
		t.Fatal(r, e)
	}
}
func TestS3_5FilterAuditNewestFirst(t *testing.T) {
	s := newStore(t)
	auditSample(t, s, 3)
	var server int64 = 9
	v, e := s.AppendAudit(t.Context(), audit.Record{Action: "server.check", ActorType: "user", ActorID: 7, ActorName: "example", ServerID: server, At: "2030-01-05T00:00:00Z", Result: "denied"})
	if e != nil {
		t.Fatal(e)
	}
	for _, f := range []audit.Filter{{Action: "server.check"}, {Actor: "example"}, {Server: server}, {Result: "denied"}, {From: "2030-01-04T00:00:00Z"}} {
		items, n, e := s.ListAudit(t.Context(), f, Page{Limit: 2})
		if e != nil || n != 1 || len(items) != 1 || items[0].ID != v.ID {
			t.Fatal(items, n, e)
		}
	}
	items, n, e := s.ListAudit(t.Context(), audit.Filter{To: "2030-01-03T00:00:00Z"}, Page{Limit: 1, Offset: 1})
	if e != nil || n != 3 || len(items) != 1 || items[0].ID != 2 {
		t.Fatal(items, n, e)
	}
}
