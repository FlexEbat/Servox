package store

import (
	"servox/internal/validate"
)

func (t *AuthTx) InventoryGroup(id int64) (ServerGroup, error) {
	g, ok, e := scanGroup(t.db.QueryRowContext(t.ctx, "SELECT id,name,position FROM server_group WHERE id=?", id))
	if e == nil && !ok {
		return g, ErrInventoryNotFound
	}
	g.Name = validate.SafeDisplay(g.Name)
	return g, e
}
func (t *AuthTx) InventoryGroups() ([]ServerGroup, error) {
	rows, e := t.db.QueryContext(t.ctx, "SELECT id,name,position FROM server_group ORDER BY position,servox_fold(name),id")
	if e != nil {
		return nil, e
	}
	defer func() { _ = rows.Close() }()
	out := []ServerGroup{}
	for rows.Next() {
		g, _, e := scanGroup(rows)
		if e != nil {
			return nil, e
		}
		g.Name = validate.SafeDisplay(g.Name)
		out = append(out, g)
	}
	return out, rows.Err()
}
func (t *AuthTx) SaveInventoryGroup(id int64, name string, position int) (ServerGroup, error) {
	n, e := groupName(t.ctx, t.db, name, position, id)
	if e != nil {
		return ServerGroup{}, e
	}
	if id == 0 {
		g, _, e := scanGroup(t.db.QueryRowContext(t.ctx, "INSERT INTO server_group(name,position) VALUES(?,?) RETURNING id,name,position", n, position))
		return g, e
	}
	g, ok, e := scanGroup(t.db.QueryRowContext(t.ctx, "UPDATE server_group SET name=?,position=? WHERE id=? RETURNING id,name,position", n, position, id))
	if e == nil && !ok {
		return g, ErrInventoryNotFound
	}
	return g, e
}
func (t *AuthTx) DropInventoryGroup(id int64) error {
	var reserved bool
	if e := t.db.QueryRowContext(t.ctx, protectedInventoryGroup, id).Scan(&reserved); e != nil {
		return e
	}
	if reserved {
		return ErrInventoryConflict
	}
	ok, e := t.changed("DELETE FROM server_group WHERE id=?", id)
	if e == nil && !ok {
		return ErrInventoryNotFound
	}
	return e
}
func (t *AuthTx) InventoryTags() ([]string, error) {
	rows, e := t.db.QueryContext(t.ctx, "SELECT DISTINCT tag FROM server_tag ORDER BY tag")
	if e != nil {
		return nil, e
	}
	defer func() { _ = rows.Close() }()
	out := []string{}
	for rows.Next() {
		var v string
		if e := rows.Scan(&v); e != nil {
			return nil, e
		}
		if tag, c := validate.Tag(v); c == "" {
			out = append(out, tag)
		}
	}
	return out, rows.Err()
}
