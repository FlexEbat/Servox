package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type Session struct {
	ID          string    `json:"id"`
	UserID      int64     `json:"-"`
	CreatedAt   time.Time `json:"created_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	StepUpUntil time.Time `json:"-"`
	IP          string    `json:"ip"`
	UserAgent   string    `json:"user_agent"`
	Current     bool      `json:"current"`
}

// Expired applies the original absolute expiry and both live policy deadlines.
func (s Session) Expired(now time.Time, idle, absolute time.Duration) bool {
	return !now.Before(s.ExpiresAt) || !now.Before(s.CreatedAt.Add(absolute)) || !now.Before(s.LastSeenAt.Add(idle))
}
func scanSession(row scanner) (Session, bool, error) {
	var s Session
	var created, seen, expires UTC
	var step string
	e := row.Scan(&s.ID, &s.UserID, &created, &seen, &expires, &step, &s.IP, &s.UserAgent)
	if errors.Is(e, sql.ErrNoRows) {
		return Session{}, false, nil
	}
	s.CreatedAt, s.LastSeenAt, s.ExpiresAt = created.Time, seen.Time, expires.Time
	if e == nil && step != "" {
		s.StepUpUntil, e = time.Parse(time.RFC3339Nano, step)
	}
	return s, e == nil, e
}

const sessionFields = "id,user_id,created_at,last_seen_at,expires_at,step_up_until,ip,user_agent"

func (t *AuthTx) CreateSession(s Session) error {
	return t.exec("INSERT INTO session("+sessionFields+") VALUES(?,?,?,?,?,?,?,?)", s.ID, s.UserID, stamp(s.CreatedAt), stamp(s.LastSeenAt), stamp(s.ExpiresAt), stamp(s.StepUpUntil), s.IP, s.UserAgent)
}
func (t *AuthTx) GetSession(id string) (Session, bool, error) {
	return scanSession(t.db.QueryRowContext(t.ctx, "SELECT "+sessionFields+" FROM session WHERE id=?", id))
}
func (t *AuthTx) TouchSession(id string, now time.Time) error {
	return t.exec("UPDATE session SET last_seen_at=? WHERE id=?", stamp(now), id)
}
func (t *AuthTx) SetStepUp(id string, until time.Time) error {
	return t.exec("UPDATE session SET step_up_until=? WHERE id=?", stamp(until), id)
}
func (t *AuthTx) DeleteSession(id string, user int64) (bool, error) {
	return t.changed("DELETE FROM session WHERE id=? AND user_id=?", id, user)
}
func (t *AuthTx) DeleteSessionsByUser(id int64, except string) error {
	return t.exec("DELETE FROM session WHERE user_id=? AND id<>?", id, except)
}
func (t *AuthTx) PurgeExpiredSessions(now time.Time) error {
	return t.exec("DELETE FROM session WHERE expires_at<=?", stamp(now))
}
func (t *AuthTx) ListSessions(id int64, current string, idle, absolute time.Duration, now time.Time) ([]Session, error) {
	rows, e := t.db.QueryContext(t.ctx, "SELECT "+sessionFields+" FROM session WHERE user_id=? ORDER BY created_at DESC,id", id)
	if e != nil {
		return nil, e
	}
	defer func() { _ = rows.Close() }()
	out := []Session{}
	retired := []string{}
	for rows.Next() {
		s, _, e := scanSession(rows)
		if e != nil {
			return nil, e
		}
		if !s.Expired(now, idle, absolute) {
			s.Current = s.ID == current
			out = append(out, s)
		} else {
			retired = append(retired, s.ID)
		}
	}
	// rows is exhausted/closed. Retirement and this listing share one transaction.
	for _, key := range retired {
		if _, e := t.DeleteSession(key, id); e != nil {
			return nil, e
		}
	}
	return out, rows.Err()
}

func (s *Store) GetSession(ctx context.Context, id string) (Session, bool, error) {
	return scanSession(s.main.QueryRowContext(ctx, "SELECT "+sessionFields+" FROM session WHERE id=?", id))
}
