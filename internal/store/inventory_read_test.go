package store

import (
	"errors"
	"servox/internal/validate"
	"testing"
	"time"
)

func TestInventoryProjectionAndImportedData(t *testing.T) {
	db := newStore(t)
	e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		g, e := tx.SaveInventoryGroup(0, "group", 0)
		if e != nil {
			return e
		}
		if _, e = tx.SaveInventoryGroup(999, "unused", 0); !errors.Is(e, ErrInventoryNotFound) {
			t.Fatal("missing section", e)
		}
		if e = tx.DropInventoryGroup(999); !errors.Is(e, ErrInventoryNotFound) {
			t.Fatal("missing delete", e)
		}
		if _, e = tx.InventoryGroup(999); !errors.Is(e, ErrInventoryNotFound) {
			t.Fatal("missing get", e)
		}
		s, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "Local", Host: "demo.invalid", Port: 22}, &g.ID, time.Now())
		if e != nil {
			return e
		}
		if e = tx.exec("UPDATE server SET status='online',country='XX',maintenance_until='bad',name=?,description=? WHERE id=?", "ea\u202est", "before\x1b[32m<demo>\x1b[0m", s.ID); e != nil {
			return e
		}
		if e = tx.exec("INSERT INTO server_tag(server_id,tag) VALUES(?,'invalid.tag')", s.ID); e != nil {
			return e
		}
		v, e := tx.InventoryServer(s.ID)
		if e != nil || v.InventoryOnly || v.Status != "unknown" || v.Country != "" || v.Name != "east" || v.Description != "before<demo>" || v.MaintenanceUntil != nil || len(v.Tags) != 0 {
			t.Fatal("imported metadata exposed a control or claimed a current state", e)
		}
		tags, e := tx.InventoryTags()
		if e != nil || len(tags) != 0 {
			t.Fatal("invalid tag was returned", e)
		}
		if _, e = tx.SaveInventoryServer(s.ID, v.ServerInput, nil, time.Now()); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("changed managed row", e)
		}
		if e = tx.exec("UPDATE server SET status='unknown' WHERE id=?", s.ID); e != nil {
			return e
		}
		if e = tx.exec("DELETE FROM meta WHERE key='inventory.card.1'"); e != nil {
			return e
		}
		v, e = tx.InventoryServer(s.ID)
		if e != nil || v.InventoryOnly {
			t.Fatal("unmarked import writable", e)
		}
		if _, e = tx.SaveInventoryServer(0, validate.ServerInput{}, nil, time.Now()); e == nil || e.Error() != "name_required" {
			t.Fatal("invalid direct input", e)
		}
		if _, e = tx.SaveInventoryGroup(0, "\u202efake", 0); e == nil || e.Error() != "name_invalid" {
			t.Fatal("invalid group", e)
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
}
func TestInventoryUnusableStorageProjection(t *testing.T) {
	for _, op := range []string{"card row", "card list", "broken tag JSON", "group row", "tag row"} {
		t.Run(op, func(t *testing.T) {
			db := newStore(t)
			err := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				s, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "Fixture", Host: "host.invalid", Port: 22}, nil, time.Now())
				if e != nil {
					return e
				}
				switch op {
				case "card row":
					_, e = scanInventory(tx.db.QueryRowContext(tx.ctx, "SELECT 1"))
					return e
				case "card list":
					if e = tx.exec("PRAGMA ignore_check_constraints=ON"); e != nil {
						t.Fatal(e)
					}
					if e = tx.exec("UPDATE server SET port='bad' WHERE id=?", s.ID); e != nil {
						t.Fatal(e)
					}
					_, _, e = tx.InventoryServers(InventoryFilter{}, Page{Limit: 10})
				case "broken tag JSON":
					_, e = scanInventory(tx.db.QueryRowContext(tx.ctx, "SELECT 1,'N','a.invalid',22,NULL,'','','unknown',NULL,'not JSON',1"))
				case "group row":
					if e = tx.exec("INSERT INTO server_group(name,position) VALUES('corrupt','not a number')"); e != nil {
						t.Fatal(e)
					}
					_, e = tx.InventoryGroups()
				case "tag row":
					if e = tx.exec("DROP TABLE server_tag"); e != nil {
						t.Fatal(e)
					}
					if e = tx.exec("CREATE TABLE server_tag(tag TEXT)"); e != nil {
						t.Fatal(e)
					}
					if e = tx.exec("INSERT INTO server_tag VALUES(NULL)"); e != nil {
						t.Fatal(e)
					}
					_, e = tx.InventoryTags()
				}
				return e
			})
			if err == nil {
				t.Fatal("schema or projection error was ignored")
			}
		})
	}
}
