package auth

import (
	"encoding/json"
	"servox/internal/audit"
	"servox/internal/store"
	"strconv"
	"testing"
	"time"
)

func TestInventoryBulkMaintenanceAuditFailureAndReauthorization(t *testing.T) {
	for _, mode := range []string{"second audit", "session revoked"} {
		t.Run(mode, func(t *testing.T) {
			l := fixture(t)
			u, session := elevated(l)
			a := hostKeyCard(l, "127.0.0.1", 2222)
			b := hostKeyCard(l, "127.0.0.2", 2222)
			var targets []store.MaintenanceTarget
			l.tx(func(tx *store.AuthTx) error {
				for _, id := range []int64{a.ID, b.ID} {
					v, e := tx.InventoryDetail(id)
					if e != nil {
						return e
					}
					targets = append(targets, store.MaintenanceTarget{ID: v.ID, Revision: v.EndpointRevision})
				}
				return nil
			})
			if mode == "second audit" {
				if b.ID != 2 {
					t.Fatal("fixture changed")
				}
				if e := l.fault("bulk-audit-second"); e != nil {
					t.Fatal(e)
				}
			}
			ctx := AuditContext(t.Context(), "server.maintenance_bulk", "", "192.0.2.1")
			result, e := l.Protected(ctx, session, "servers.maintenance.bulk", func() (Input, error) {
				if mode == "session revoked" {
					l.tx(func(tx *store.AuthTx) error { _, e := tx.DeleteSession(digest(session), u.ID); return e })
				}
				return Input{MaintenanceTargets: targets, Identity: map[string]json.RawMessage{"until": json.RawMessage(strconv.Quote(l.now().Add(time.Hour).Format(time.RFC3339Nano)))}}, nil
			})
			want := 500
			if mode == "session revoked" {
				want = 401
			}
			if MapError(e).Status != want || result.Data != nil {
				t.Fatal("unauthorized or unaudited write was reported as committed", e)
			}
			l.tx(func(tx *store.AuthTx) error {
				for _, x := range targets {
					v, e := tx.InventoryDetail(x.ID)
					if e != nil {
						return e
					}
					if v.MaintenanceUntil != nil || v.EndpointRevision != x.Revision {
						t.Fatal("partial maintenance escaped rollback")
					}
				}
				return nil
			})
			events, _, e := l.db.ListAudit(t.Context(), audit.Filter{Action: "server.maintenance_bulk", Result: "ok"}, store.Page{Limit: 30})
			if e != nil || len(events) != 0 {
				t.Fatal("partial success audit escaped transaction", e)
			}
		})
	}
}
