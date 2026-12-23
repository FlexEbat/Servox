package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
	"modernc.org/sqlite"
	"servox/internal/validate"
	"strings"
)

type ServerGroup struct {
	ID       int64  `json:"id,string"`
	Name     string `json:"name"`
	Position int    `json:"position"`
}
type NewServerGroup struct {
	Name     string
	Position int
}
type ServerGroupPatch struct {
	Name     *string
	Position *int
}
type ServerGroupFilter struct {
	Name     *string
	Position *int
}
type Page struct{ Limit, Offset int }

func folded(s string) string { return norm.NFC.String(cases.Fold().String(norm.NFC.String(s))) }
func init() {
	sqlite.MustRegisterDeterministicScalarFunction("servox_fold", 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		s, ok := wireText(args[0])
		if !ok {
			return nil, errors.New("expected a name")
		}
		return folded(s), nil
	})
}
func scanGroup(row interface{ Scan(...any) error }) (ServerGroup, bool, error) {
	var g ServerGroup
	e := row.Scan(&g.ID, &g.Name, &g.Position)
	if errors.Is(e, sql.ErrNoRows) {
		return ServerGroup{}, false, nil
	}
	return g, e == nil, e
}
func groupName(ctx context.Context, tx *sql.Tx, name string, position int, except int64) (string, error) {
	g, code := validate.Group(validate.GroupInput{Name: name, Position: position})
	if code != "" {
		return "", &InventoryValidation{code}
	}
	var taken bool
	if e := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM server_group WHERE servox_fold(name)=? AND id<>?)", folded(g.Name), except).Scan(&taken); e != nil {
		return "", e
	}
	if taken {
		return "", ErrInventoryNameTaken
	}
	return g.Name, nil
}
func (s *Store) CreateServerGroup(ctx context.Context, in NewServerGroup) (ServerGroup, error) {
	var g ServerGroup
	e := s.Tx(ctx, func(t *Tx) error {
		n, e := groupName(ctx, t.db, in.Name, in.Position, 0)
		if e != nil {
			return e
		}
		g, _, e = scanGroup(t.db.QueryRowContext(ctx, "INSERT INTO server_group(name,position) VALUES(?,?) RETURNING id,name,position", n, in.Position))
		return e
	})
	return g, e
}
func (s *Store) GetServerGroup(ctx context.Context, id int64) (ServerGroup, bool, error) {
	return scanGroup(s.main.QueryRowContext(ctx, "SELECT id,name,position FROM server_group WHERE id=?", id))
}
func (s *Store) UpdateServerGroup(ctx context.Context, id int64, patch ServerGroupPatch) (ServerGroup, bool, error) {
	var g ServerGroup
	var ok bool
	e := s.Tx(ctx, func(t *Tx) error {
		var err error
		g, ok, err = scanGroup(t.db.QueryRowContext(ctx, "SELECT id,name,position FROM server_group WHERE id=?", id))
		if err != nil || !ok {
			return err
		}
		if patch.Name != nil {
			g.Name = *patch.Name
		}
		if patch.Position != nil {
			g.Position = *patch.Position
		}
		g.Name, err = groupName(ctx, t.db, g.Name, g.Position, id)
		if err != nil {
			return err
		}
		g, ok, err = scanGroup(t.db.QueryRowContext(ctx, "UPDATE server_group SET name=?,position=? WHERE id=? RETURNING id,name,position", g.Name, g.Position, id))
		return err
	})
	if e != nil {
		return ServerGroup{}, false, e
	}
	return g, ok, nil
}
func (s *Store) DeleteServerGroup(ctx context.Context, id int64) (bool, error) {
	r, e := s.main.ExecContext(ctx, "DELETE FROM server_group WHERE id=?", id)
	if e != nil {
		return false, e
	}
	n, e := r.RowsAffected()
	return n > 0, e
}
func (s *Store) ListServerGroups(ctx context.Context, f ServerGroupFilter, p Page) ([]ServerGroup, int, error) {
	if p.Limit < 1 || p.Limit > 200 || p.Offset < 0 {
		return nil, 0, fmt.Errorf("invalid page")
	}
	pattern := "%"
	if f.Name != nil {
		pattern = "%" + strings.NewReplacer("\\", "\\\\", "%", "\\%", "_", "\\_").Replace(folded(*f.Name)) + "%"
	}
	groups := []ServerGroup{}
	var total int
	e := s.Tx(ctx, func(t *Tx) error {
		const where = ` WHERE servox_fold(name) LIKE ? ESCAPE '\' AND (? IS NULL OR position=?)`
		if e := t.db.QueryRowContext(ctx, "SELECT count(*) FROM server_group"+where, pattern, f.Position, f.Position).Scan(&total); e != nil {
			return e
		}
		rows, e := t.db.QueryContext(ctx, "SELECT id,name,position FROM server_group"+where+" ORDER BY position,id LIMIT ? OFFSET ?", pattern, f.Position, f.Position, p.Limit, p.Offset)
		if e != nil {
			return e
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			g, _, e := scanGroup(rows)
			if e != nil {
				return e
			}
			groups = append(groups, g)
		}
		return rows.Err()
	})
	if e != nil {
		return nil, 0, e
	}
	return groups, total, nil
}
