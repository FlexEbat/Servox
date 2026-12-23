package store

import (
	"errors"
	"servox/internal/audit"
	"testing"
)

type failedAuditIterator struct {
	next bool
	err  error
}

func (r failedAuditIterator) Next() bool        { return r.next }
func (r failedAuditIterator) Scan(...any) error { return r.err }
func (r failedAuditIterator) Err() error        { return r.err }
func TestS3_4IteratorErrorsAreNotIntegrityVerdicts(t *testing.T) {
	err := errors.New("fixture cursor interrupted")
	cp := audit.Checkpoint{Hash: audit.Genesis}
	for _, next := range []bool{false, true} {
		v, e := verifyAuditRows(cp, cp, failedAuditIterator{next, err})
		if !errors.Is(e, err) || v.OK || v.FirstBroken != 0 {
			t.Fatal(v, e)
		}
	}
	s := newStore(t)
	auditSample(t, s, 1)
	if _, e := s.main.Exec("UPDATE audit_event SET prev_hash='invalid fixture digest'"); e != nil {
		t.Fatal(e)
	}
	if e := s.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		rows, e := tx.db.QueryContext(tx.ctx, "SELECT "+auditFields+" FROM audit_event ORDER BY id")
		if e != nil {
			return e
		}
		defer func() { _ = rows.Close() }()
		_, e = verifyAuditRows(audit.Checkpoint{Hash: "invalid fixture digest"}, cp, rows)
		if e == nil {
			t.Fatal("unreadable anchor accepted")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}
