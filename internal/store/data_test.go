package store_test

import (
	"context"
	"encoding/json"
	"servox/internal/store"
	"servox/internal/testutil"
	"testing"
)

func TestS0A_6DataAPI(t *testing.T) {
	s := testutil.Storage(t)
	ctx := context.Background()
	name := "Bob's_;%\\"
	g, e := s.CreateServerGroup(ctx, store.NewServerGroup{Name: name, Position: 1})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CreateServerGroup(ctx, store.NewServerGroup{Name: "Other group"}); e != nil {
		t.Fatal(e)
	}
	for _, part := range []string{"'", ";", "%", "_", "\\", "BOB"} {
		items, n, e := s.ListServerGroups(ctx, store.ServerGroupFilter{Name: &part}, store.Page{Limit: 10})
		if e != nil || n != 1 || len(items) != 1 || items[0].ID != g.ID {
			t.Fatalf("literal %q: %v, %d, %v", part, items, n, e)
		}
	}
	if _, ok, e := s.GetServerGroup(ctx, 9999); ok || e != nil {
		t.Fatal(ok, e)
	}
	if _, ok, e := s.UpdateServerGroup(ctx, 9999, store.ServerGroupPatch{Name: &name}); ok || e != nil {
		t.Fatal(ok, e)
	}
	if ok, e := s.DeleteServerGroup(ctx, 9999); ok || e != nil {
		t.Fatal(ok, e)
	}
	n := "  Cafe\u0301  "
	u, ok, e := s.UpdateServerGroup(ctx, g.ID, store.ServerGroupPatch{Name: &n})
	if e != nil || !ok || u.Name != "Café" || u.Position != 1 {
		t.Fatal(u, ok, e)
	}
	if _, e := s.CreateServerGroup(ctx, store.NewServerGroup{Name: "café"}); e == nil {
		t.Fatal("duplicate case-normalized name accepted")
	}
	if ok, e := s.DeleteServerGroup(ctx, g.ID); e != nil || !ok {
		t.Fatal(ok, e)
	}
	next, e := s.CreateServerGroup(ctx, store.NewServerGroup{Name: name})
	if e != nil || next.ID <= g.ID {
		t.Fatal(next, e)
	}
	if _, _, e := s.ListServerGroups(ctx, store.ServerGroupFilter{}, store.Page{Limit: 201}); e == nil {
		t.Fatal("page above max accepted")
	}
}
func TestS0A_6SettingsAndMetadata(t *testing.T) {
	s := testutil.Storage(t)
	ctx := context.Background()
	if v, ok, e := s.GetMeta(ctx, "schema_version"); e != nil || !ok || v != "2" {
		t.Fatal(v, ok, e)
	}
	if e := s.PutMeta(ctx, "schema_version", "0"); e == nil {
		t.Fatal("version overwritten outside migrations")
	}
	if _, ok, e := s.GetMeta(ctx, "missing"); ok || e != nil {
		t.Fatal(ok, e)
	}
	if e := s.Tx(ctx, func(tx *store.Tx) error {
		if e := tx.PutMeta(ctx, "test-anchor", "a"); e != nil {
			return e
		}
		v, ok, e := tx.GetMeta(ctx, "test-anchor")
		if e != nil || !ok || v != "a" {
			t.Fatal(v, ok, e)
		}
		return tx.PutSetting(ctx, "retention.jobs_days", json.RawMessage("47"))
	}); e != nil {
		t.Fatal(e)
	}
	all, e := s.GetSettings()
	if e != nil || string(all["retention.jobs_days"]) != "47" || string(all["auth.require_2fa"]) != "true" {
		t.Fatal(all, e)
	}
}
