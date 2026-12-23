package store_test

import (
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	"servox/internal/audit"
	"servox/internal/auth"
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/internal/validate"
)

func TestInventoryStorageFailureRollsBackMetadataAndAudit(t *testing.T) {
	for _, op := range []string{"groups.list", "groups.create", "groups.patch", "groups.delete", "tags.list", "servers.get", "servers.list", "servers.create", "servers.patch", "servers.maintenance", "servers.forget"} {
		t.Run(op, func(t *testing.T) {
			fault := errors.New("fixture statement unavailable")
			when, count, active := 0, 0, false
			db := store.AuthFaultFixture(t, func(string) error {
				if active {
					count++
					if count == when {
						return fault
					}
				}
				return nil
			})
			key := secrets.New(make([]byte, 32))
			defer key.Wipe()
			svc := auth.New(db, key)
			now := time.Now()
			ctx := t.Context()
			e := db.AuthTransaction(ctx, func(tx *store.AuthTx) error {
				u, e := tx.CreateUser(store.NewUser{Profile: validate.UserInput{Username: "owner", Locale: "ru", Theme: "system", Timezone: "UTC"}, Role: store.RoleAdmin}, now)
				if e != nil {
					return e
				}
				if e = tx.SetSeed(u.ID, "fixture-marker", true, -1); e != nil {
					return e
				}
				if e = tx.CreateSession(store.Session{ID: hashText("catalog-session"), UserID: u.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), StepUpUntil: now.Add(4 * time.Minute)}); e != nil {
					return e
				}
				g, e := tx.SaveInventoryGroup(0, "Saved", 0)
				if e != nil {
					return e
				}
				_, e = tx.SaveInventoryServer(0, validate.ServerInput{Name: "Record", Host: "db.invalid", Port: 22, Tags: []string{"fixture"}}, &g.ID, now)
				return e
			})
			if e != nil {
				t.Fatal(e)
			}
			snapshot := func() string {
				t.Helper()
				var card, groups, tags any
				e := db.AuthTransaction(ctx, func(tx *store.AuthTx) error {
					var err error
					card, _, err = tx.InventoryServers(store.InventoryFilter{}, store.Page{Limit: 10})
					if err != nil {
						return err
					}
					groups, err = tx.InventoryGroups()
					if err != nil {
						return err
					}
					tags, err = tx.InventoryTags()
					return err
				})
				if e != nil {
					t.Fatal(e)
				}
				events, n, e := db.ListAudit(ctx, audit.Filter{}, store.Page{Limit: 20})
				if e != nil {
					t.Fatal(e)
				}
				data, e := json.Marshal([]any{card, groups, tags, events, n})
				if e != nil {
					t.Fatal(e)
				}
				return string(data)
			}
			original := snapshot()
			in := auth.Input{ID: "1", Page: store.Page{Limit: 10}, Identity: map[string]json.RawMessage{}}
			switch op {
			case "groups.create", "groups.patch":
				in.Identity["name"] = json.RawMessage(`"Fresh"`)
			case "servers.create", "servers.patch":
				in.Identity = map[string]json.RawMessage{"name": json.RawMessage(`"Updated"`), "host": json.RawMessage(`"new.invalid"`), "port": json.RawMessage("2222"), "group_id": json.RawMessage(`"1"`), "tags": json.RawMessage(`["x","y"]`)}
			case "servers.maintenance":
				in.Identity["until"] = json.RawMessage(strconv.Quote(now.Add(time.Hour).UTC().Format(time.RFC3339)))
			case "servers.forget":
				in.Identity = map[string]json.RawMessage{"mode": json.RawMessage(`"forget"`), "confirm_name": json.RawMessage(`"Record"`)}
			}
			for when = 1; when <= 80; when++ {
				count = 0
				active = true
				_, e := svc.Protected(auth.AuditContext(ctx, "server.fixture", "1", ""), "catalog-session", op, func() (auth.Input, error) { return in, nil })
				active = false
				if e == nil {
					if count != when-1 {
						t.Fatal("skipped a failed statement", when, count)
					}
					return
				}
				if !errors.Is(e, fault) {
					t.Fatal("storage failure was replaced", when, e)
				}
				if snapshot() != original {
					t.Fatal("failure committed a partial mutation", when)
				}
			}
			t.Fatal("unbounded transaction")
		})
	}
}
