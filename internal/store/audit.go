package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"servox/internal/audit"
	"time"
)

var errAudit = errors.New("inconsistent audit history")

const auditFields = "id,at,actor_type,COALESCE(actor_id,0),actor_name,action,entity_type,COALESCE(entity_id,0),COALESCE(server_id,0),ip,result,details,prev_hash,hash"
const chronologicalAudit = "SELECT " + auditFields + " FROM audit_event ORDER BY id"

func (t *AuthTx) checkpoint(k string) (audit.Checkpoint, error) {
	v, e := t.Meta(k)
	if e != nil {
		return audit.Checkpoint{}, e
	}
	if v == "" {
		return audit.Checkpoint{Hash: audit.Genesis}, nil
	}
	var cp audit.Checkpoint
	if e = json.Unmarshal([]byte(v), &cp); e != nil || cp.ID < 0 || !audit.ValidHash(cp.Hash) || (cp.ID == 0 && cp.Hash != audit.Genesis) {
		return cp, errAudit
	}
	return cp, nil
}
func (t *AuthTx) saveCheckpoint(k string, cp audit.Checkpoint) error {
	v, _ := json.Marshal(cp)
	return t.SetMeta(k, string(v))
}
func (t *AuthTx) lastAudit() (audit.Checkpoint, bool, error) {
	var p audit.Checkpoint
	e := t.db.QueryRowContext(t.ctx, "SELECT id,hash FROM audit_event ORDER BY id DESC LIMIT 1").Scan(&p.ID, &p.Hash)
	if errors.Is(e, sql.ErrNoRows) {
		return p, false, nil
	}
	return p, e == nil, e
}

// AppendAudit is the only audit writer; call it inside the same transaction as
// the action it describes. A separately stored tip also detects a missing tail.
func (t *AuthTx) AppendAudit(r audit.Record) (audit.Event, error) {
	var ev audit.Event
	if !r.Details.Valid() {
		return ev, errAudit
	}
	tip, e := t.checkpoint("audit.tip")
	if e != nil {
		return ev, e
	}
	last, exists, e := t.lastAudit()
	if e != nil {
		return ev, e
	}
	if !exists {
		last, e = t.checkpoint("audit.anchor")
		if e != nil {
			return ev, e
		}
	}
	if last != tip {
		return ev, errAudit
	}
	r.ID = tip.ID + 1
	r.At, e = audit.Time(r.At)
	if e != nil {
		return ev, e
	}
	h, e := audit.Fingerprint(tip.Hash, r)
	if e != nil {
		return ev, e // servox-cov:uncovered: The preceding checkpoint read validated the digest; Fingerprint rejects only malformed previous digests.
	}
	d, _ := json.Marshal(r.Details)
	_, e = t.db.ExecContext(t.ctx, "INSERT INTO audit_event(id,at,actor_type,actor_id,actor_name,action,entity_type,entity_id,server_id,ip,result,details,prev_hash,hash) VALUES(?,?,?,NULLIF(?,0),?,?,?,NULLIF(?,0),NULLIF(?,0),?,?,?,?,?)", r.ID, r.At, r.ActorType, r.ActorID, r.ActorName, r.Action, r.EntityType, r.EntityID, r.ServerID, r.IP, r.Result, string(d), tip.Hash, h)
	if e != nil {
		return ev, e
	}
	ev = audit.Event{Record: r, PrevHash: tip.Hash, Hash: h}
	return ev, t.saveCheckpoint("audit.tip", audit.Checkpoint{ID: r.ID, Hash: h})
}
func (s *Store) AppendAudit(ctx context.Context, r audit.Record) (audit.Event, error) {
	var v audit.Event
	e := s.AuthTransaction(ctx, func(t *AuthTx) error { var e error; v, e = t.AppendAudit(r); return e })
	return v, e
}
func scanAudit(row interface{ Scan(...any) error }) (audit.Event, error) {
	var e audit.Event
	var raw string
	if err := row.Scan(&e.ID, &e.At, &e.ActorType, &e.ActorID, &e.ActorName, &e.Action, &e.EntityType, &e.EntityID, &e.ServerID, &e.IP, &e.Result, &raw, &e.PrevHash, &e.Hash); err != nil {
		return e, err
	}
	if err := json.Unmarshal([]byte(raw), &e.Details); err != nil {
		return e, errAudit
	}
	canonical, _ := json.Marshal(e.Details)
	if !e.Details.Valid() || string(canonical) != raw {
		return e, errAudit
	}
	return e, nil
}
func (t *AuthTx) VerifyAuditChain() (audit.Verification, error) {
	var v audit.Verification
	anchor, e := t.checkpoint("audit.anchor")
	if e != nil {
		return v, e
	}
	tip, e := t.checkpoint("audit.tip")
	if e != nil {
		return v, e
	}
	rows, e := t.db.QueryContext(t.ctx, chronologicalAudit)
	if e != nil {
		return v, e
	}
	defer func() { _ = rows.Close() }()
	return verifyAuditRows(anchor, tip, rows)
}

type auditRows interface {
	Next() bool
	Scan(...any) error
	Err() error
}

func verifyAuditRows(anchor, tip audit.Checkpoint, rows auditRows) (audit.Verification, error) {
	var v audit.Verification
	last := anchor
	v.OKThrough = last.ID
	for rows.Next() {
		ev, e := scanAudit(rows)
		if driverErr := rows.Err(); driverErr != nil {
			return v, driverErr
		}
		if e != nil || ev.ID != last.ID+1 || ev.PrevHash != last.Hash {
			v.FirstBroken = last.ID + 1
			return v, nil
		}
		h, e := audit.Fingerprint(last.Hash, ev.Record)
		if e != nil {
			return v, e
		}
		if h != ev.Hash {
			v.FirstBroken = ev.ID
			return v, nil
		}
		last = audit.Checkpoint{ID: ev.ID, Hash: h}
		v.OKThrough = last.ID
	}
	if e := rows.Err(); e != nil {
		return v, e
	}
	if last != tip {
		v.FirstBroken = last.ID + 1
		if last.ID > tip.ID {
			v.FirstBroken = tip.ID + 1
		} else if last.ID == tip.ID {
			v.FirstBroken = max(int64(1), last.ID)
		}
		v.OKThrough = min(v.OKThrough, v.FirstBroken-1)
		return v, nil
	}
	v.OK = true
	return v, nil
}
func (s *Store) VerifyAuditChain(ctx context.Context) (audit.Verification, error) {
	var v audit.Verification
	e := s.Tx(ctx, func(t *Tx) error {
		var e error
		v, e = (&AuthTx{Tx: t, ctx: ctx, mainVersion: s.mainVersion}).VerifyAuditChain()
		return e
	})
	return v, e
}
func (s *Store) PruneAudit(ctx context.Context, before time.Time) error {
	return s.AuthTransaction(ctx, func(t *AuthTx) error {
		v, e := t.VerifyAuditChain()
		if e != nil {
			return e
		}
		if !v.OK {
			return fmt.Errorf("%w at event %d", errAudit, v.FirstBroken)
		}
		var anchor audit.Checkpoint
		e = t.db.QueryRowContext(ctx, "SELECT id,hash FROM audit_event WHERE id < COALESCE((SELECT MIN(id) FROM audit_event WHERE at>=?),9223372036854775807) ORDER BY id DESC LIMIT 1", before.UTC().Format(audit.Stamp)).Scan(&anchor.ID, &anchor.Hash)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		if e = t.saveCheckpoint("audit.anchor", anchor); e != nil {
			return e
		}
		_, e = t.db.ExecContext(ctx, "DELETE FROM audit_event WHERE id<=?", anchor.ID)
		return e
	})
}

const auditWhere = " FROM audit_event WHERE (?1='' OR action=?1) AND (?2='' OR actor_name=?2) AND (?3=0 OR server_id=?3) AND (?4='' OR result=?4) AND (?5='' OR at>=?5) AND (?6='' OR at<=?6)"

func (t *AuthTx) ListAudit(f audit.Filter, p Page) ([]audit.Event, int, error) {
	var e error
	if f.From != "" {
		f.From, e = audit.Time(f.From)
		if e != nil {
			return nil, 0, e
		}
	}
	if f.To != "" {
		f.To, e = audit.Time(f.To)
		if e != nil {
			return nil, 0, e
		}
	}
	args := []any{f.Action, f.Actor, f.Server, f.Result, f.From, f.To}
	var n int
	if e = t.db.QueryRowContext(t.ctx, "SELECT count(*)"+auditWhere, args...).Scan(&n); e != nil {
		return nil, 0, e
	}
	rows, e := t.db.QueryContext(t.ctx, "SELECT "+auditFields+auditWhere+" ORDER BY id DESC LIMIT ?7 OFFSET ?8", append(args, p.Limit, p.Offset)...)
	if e != nil {
		return nil, 0, e
	}
	defer func() { _ = rows.Close() }()
	result := []audit.Event{}
	for rows.Next() {
		v, e := scanAudit(rows)
		if e != nil {
			return nil, 0, e
		}
		result = append(result, v)
	}
	return result, n, rows.Err()
}
func (s *Store) ListAudit(ctx context.Context, f audit.Filter, p Page) ([]audit.Event, int, error) {
	var v []audit.Event
	var n int
	e := s.Tx(ctx, func(t *Tx) error {
		var e error
		v, n, e = (&AuthTx{Tx: t, ctx: ctx, mainVersion: s.mainVersion}).ListAudit(f, p)
		return e
	})
	return v, n, e
}
