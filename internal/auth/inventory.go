package auth

import (
	"encoding/json"
	"time"

	"servox/internal/store"
	"servox/internal/validate"
)

// Inventory operations accept browser sessions only. The bearer dispatcher's
// explicit allowlist is intentionally independent: no previously issued key
// gains access to this catalog when the feature is installed.
func InventoryRole(op string) store.Role {
	switch op {
	case "groups.list", "tags.list", "servers.list", "servers.get":
		return store.RoleViewer
	case "servers.maintenance", "servers.maintenance.bulk":
		return store.RoleOperator
	case "servers.service-key.candidate_get", "servers.service-key.candidate_issue", "servers.service-key.candidate_discard", "servers.service-key.candidate_promote", candidateProofOp, "groups.create", "groups.patch", "groups.delete", "servers.create", "servers.patch", "servers.forget", "servers.hostkey", "servers.hostkey.accept", "servers.access.verify", factsOp, serviceProofOp, "servers.service-key.get", "servers.service-key.issue", "servers.service-key.discard":
		return store.RoleAdmin
	default:
		return ""
	}
}

func (s *Service) inventory(t *store.AuthTx, a access, op string, in Input) (Result, error) {
	var out Result
	id := int64(0)
	switch op {
	case "groups.patch", "groups.delete", "servers.get", "servers.patch", "servers.maintenance", "servers.forget":
		n, ok := validate.ParseID(in.ID)
		if !ok {
			return out, store.ErrInventoryNotFound
		}
		id = n
	}
	switch op {
	case "groups.list":
		items, e := t.InventoryGroups()
		out.Data = map[string]any{"items": items, "total": len(items)}
		return out, e
	case "tags.list":
		items, e := t.InventoryTags()
		out.Data = map[string]any{"items": items, "total": len(items)}
		return out, e
	case "groups.create", "groups.patch":
		var g store.ServerGroup
		if id != 0 {
			old, e := t.InventoryGroup(id)
			if e != nil {
				return out, e
			}
			g = old
		}
		name, ok := field(in.Identity, "name", g.Name)
		if !ok {
			return out, validation("invalid_json", "name")
		}
		pos, ok := field(in.Identity, "position", g.Position)
		if !ok {
			return out, validation("invalid_json", "position")
		}
		g, e := t.SaveInventoryGroup(id, name, pos)
		out.Data = g
		out.inventoryTarget = g.ID
		return out, e
	case "groups.delete":
		out.inventoryTarget = id
		return out, t.DropInventoryGroup(id)
	case "servers.list":
		items, n, e := t.InventoryServers(in.InventoryFilter, in.Page)
		out.Data = map[string]any{"items": items, "total": n}
		return out, e
	case "servers.get":
		rec, e := t.InventoryDetail(id)
		if e == nil {
			rec.FactsAvailable = s.factsAvailable(t, a, rec)
		}
		out.Data = rec
		return out, e
	case "servers.create", "servers.patch":
		var base store.InventoryServer
		if id != 0 {
			existing, e := t.InventoryServer(id)
			if e != nil {
				return out, e
			}
			base = existing
		}
		m, group, e := inventoryMetadata(in.Identity, base)
		if e != nil {
			return out, e
		}
		rec, e := t.SaveInventoryServer(id, m, group, a.now)
		out.Data = rec
		out.inventoryTarget = rec.ID
		return out, e
	case "servers.maintenance":
		until, e := maintenanceDeadline(in.Identity, a.now)
		if e != nil {
			return out, e
		}
		rec, e := t.SetInventoryMaintenance(id, until, a.now)
		out.Data = rec
		out.inventoryTarget = rec.ID
		return out, e
	case "servers.maintenance.bulk":
		until, e := maintenanceDeadline(in.Identity, a.now)
		if e != nil {
			return out, e
		}
		items, e := t.SetInventoryMaintenanceBatch(in.MaintenanceTargets, until, a.now)
		if e != nil {
			return out, e
		}
		out.inventoryTargets = make([]int64, 0, len(items))
		for _, v := range items {
			out.inventoryTargets = append(out.inventoryTargets, v.ID)
		}
		out.Data = map[string]any{"items": items, "total": len(items)}
		return out, nil

	case "servers.forget":
		mode, ok := field(in.Identity, "mode", "")
		if !ok || mode != "forget" {
			return out, validation("invalid_json", "mode")
		}
		name, ok := field(in.Identity, "confirm_name", "")
		if !ok || name == "" {
			return out, store.ErrInventoryConfirmation
		}
		out.inventoryTarget = id
		return out, t.ForgetInventoryServer(id, name)
	default:
		return out, store.ErrInventoryNotFound
	}
}
func maintenanceDeadline(fields map[string]json.RawMessage, now time.Time) (string, error) {
	raw, ok := fields["until"]
	if !ok {
		return "", validation("until_invalid", "until")
	}
	var input *string
	if json.Unmarshal(raw, &input) != nil {
		return "", validation("until_invalid", "until")
	}
	until, c := validate.Maintenance(input, now)
	if c != "" {
		return "", validation(c, "until")
	}
	return until, nil
}
func inventoryMetadata(fields map[string]json.RawMessage, base store.InventoryServer) (validate.ServerInput, *int64, error) {
	m := base.ServerInput
	for _, f := range []struct {
		k   string
		dst *string
	}{{"name", &m.Name}, {"host", &m.Host}, {"country", &m.Country}, {"description", &m.Description}} {
		value, ok := field(fields, f.k, *f.dst)
		if !ok {
			return m, nil, validation("invalid_json", f.k)
		}
		*f.dst = value
	}
	var ok bool
	if m.Port, ok = field(fields, "port", m.Port); !ok {
		return m, nil, validation("invalid_json", "port")
	}
	if m.Tags, ok = field(fields, "tags", m.Tags); !ok {
		return m, nil, validation("invalid_json", "tags")
	}
	group := base.GroupID
	if raw, exists := fields["group_id"]; exists {
		if string(raw) == "null" {
			group = nil
		} else {
			val, ok := field(fields, "group_id", "")
			id, valid := validate.ParseID(val)
			if !ok || !valid {
				return m, nil, store.ErrInventoryGroup
			}
			group = &id
		}
	}
	return m, group, nil
}
