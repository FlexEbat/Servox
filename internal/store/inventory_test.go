package store

import (
	"errors"
	"slices"
	"testing"
	"time"

	"servox/internal/validate"
)

func TestS4_1CatalogFiltersAndAttachments(t *testing.T) {
	db := newStore(t)
	now := time.Now().UTC()
	err := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		g, e := tx.SaveInventoryGroup(0, "Région", 2)
		if e != nil {
			return e
		}
		if _, e = tx.SaveInventoryGroup(0, "re\u0301gion", 0); !errors.Is(e, ErrInventoryNameTaken) {
			t.Fatalf("group collision: %v", e)
		}
		if _, e = tx.SaveInventoryGroup(g.ID, "Renamed", 1); e != nil {
			return e
		}
		a, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "Café%_rack", Host: "db.example.invalid", Port: 2222, Country: "NL", Tags: []string{"db", "edge"}}, &g.ID, now)
		if e != nil {
			return e
		}
		b, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "Other", Host: "2001:db8::8", Port: 22, Country: "DE"}, nil, now)
		if e != nil {
			return e
		}
		if a.Status != "unknown" || !a.InventoryOnly || a.MaintenanceUntil != nil || a.GroupID == nil || *a.GroupID != g.ID || !slices.Equal(a.Tags, []string{"db", "edge"}) || b.Tags == nil {
			t.Fatal("unverified local metadata")
		}
		if _, e = tx.SaveInventoryServer(0, validate.ServerInput{Name: "cafe\u0301%_RACK", Host: "new.invalid", Port: 1}, nil, now); !errors.Is(e, ErrInventoryNameTaken) {
			t.Fatalf("server collision %v", e)
		}
		for _, q := range []InventoryFilter{{Query: "CAFE\u0301"}, {Query: "%_"}, {Query: "DB.EXAMPLE"}, {GroupID: g.ID, Country: "NL", Tag: "db", Status: "unknown"}} {
			rows, total, e := tx.InventoryServers(q, Page{Limit: 10})
			if e != nil || total != 1 || len(rows) != 1 || rows[0].ID != a.ID {
				t.Fatalf("catalogue filter: %d %v", total, e)
			}
		}
		rows, n, e := tx.InventoryServers(InventoryFilter{}, Page{Limit: 1, Offset: 1})
		if e != nil || len(rows) != 1 || n != 2 || rows[0].ID != b.ID {
			t.Fatalf("stable pagination %d %v", n, e)
		}
		if _, e = tx.db.ExecContext(tx.ctx, "UPDATE server SET status='offline' WHERE id=?", b.ID); e != nil {
			return e
		}
		rows, n, e = tx.InventoryServers(InventoryFilter{Status: "offline"}, Page{Limit: 10})
		if e != nil || len(rows) != 1 || n != 1 || rows[0].Status != "offline" {
			t.Fatalf("recorded offline only %d %v", n, e)
		}
		meta := a.ServerInput
		meta.Tags = []string{"updated"}
		meta.Name = "Notebook"
		if _, e = tx.SaveInventoryServer(a.ID, meta, &g.ID, now); e != nil {
			return e
		}
		tags, e := tx.InventoryTags()
		if e != nil || !slices.Equal(tags, []string{"updated"}) {
			t.Fatalf("tags %v %v", tags, e)
		}
		groups, e := tx.InventoryGroups()
		if e != nil || len(groups) != 1 || groups[0].Name != "Renamed" || groups[0].Position != 1 {
			t.Fatal(groups, e)
		}
		if e = tx.DropInventoryGroup(g.ID); e != nil {
			return e
		}
		a, e = tx.InventoryServer(a.ID)
		if e != nil || a.GroupID != nil || a.Name != "Notebook" {
			t.Fatal("dropping section lost server", e)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
func TestLocalInventoryPreservesImportedStateAndHistory(t *testing.T) {
	db := newStore(t)
	now := time.Now()
	e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		g, e := tx.SaveInventoryGroup(0, "Section", 0)
		if e != nil {
			return e
		}
		a, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "Local", Host: "doc.invalid", Port: 22}, &g.ID, now)
		if e != nil {
			return e
		}
		until := now.Add(time.Hour).UTC().Format(time.RFC3339)
		updated, e := tx.SetInventoryMaintenance(a.ID, until, now)
		if e != nil || updated.MaintenanceUntil == nil || *updated.MaintenanceUntil != until {
			t.Fatal("maintenance did not persist", e)
		}
		updated, e = tx.SetInventoryMaintenance(a.ID, "", now)
		if e != nil || updated.MaintenanceUntil != nil {
			t.Fatal("maintenance did not clear", e)
		}
		if e = tx.ForgetInventoryServer(a.ID, "wrong"); !errors.Is(e, ErrInventoryConfirmation) {
			t.Fatal("unconfirmed forget", e)
		}
		if e = tx.exec("INSERT INTO job(idempotency_key,request_hash,kind,status,title,body_snapshot,params,targets,options,source,actor_type,actor_name,trace_id,depth,created_at,started_at,finished_at) VALUES('inventory','fixture','script','succeeded','history','','{}','[]','{}','manual','system','fixture','',0,'','','')"); e != nil {
			return e
		}
		if e = tx.exec("INSERT INTO job_run(job_id,server_id,server_name,attempt,status,error_code,output_truncated,queued_at,started_at,finished_at) VALUES(1,?,'Local',1,'running','',0,'','','')", a.ID); e != nil {
			return e
		}
		for _, st := range []string{"queued", "running", "unknown"} {
			if e = tx.exec("UPDATE job_run SET status=?", st); e != nil {
				return e
			}
			if e = tx.ForgetInventoryServer(a.ID, a.Name); !errors.Is(e, ErrInventoryBusy) {
				t.Fatal("active or indeterminate run forgotten", st, e)
			}
		}
		if e = tx.exec("UPDATE job_run SET status='succeeded'"); e != nil {
			return e
		}
		if e = tx.exec("INSERT INTO server_credential VALUES(?,'','','','','')", a.ID); e != nil {
			return e
		}
		managed, e := tx.InventoryServer(a.ID)
		if e != nil || managed.InventoryOnly {
			t.Fatal("managed row writable", e)
		}
		if e = tx.DropInventoryGroup(g.ID); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("managed group ref changed", e)
		}
		if _, e = tx.SetInventoryMaintenance(a.ID, "", now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("managed maintenance", e)
		}
		if e = tx.ForgetInventoryServer(a.ID, a.Name); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("credential row lost", e)
		}
		if e = tx.exec("DELETE FROM server_credential WHERE server_id=?", a.ID); e != nil {
			return e
		}
		if e = tx.ForgetInventoryServer(a.ID, a.Name); e != nil {
			return e
		}
		if _, e = tx.InventoryServer(a.ID); !errors.Is(e, ErrInventoryNotFound) {
			t.Fatal("forgotten row still exists", e)
		}
		var ok bool
		e = tx.db.QueryRowContext(tx.ctx, "SELECT EXISTS(SELECT 1 FROM job_run WHERE server_id IS NULL AND server_name='Local' AND status='succeeded')").Scan(&ok)
		if e != nil || !ok {
			t.Fatal("history destroyed", e)
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
}
