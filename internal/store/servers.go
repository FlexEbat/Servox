package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"servox/internal/validate"
)

var (
	ErrInventoryNotFound     = errors.New("inventory record not found")
	ErrInventoryNameTaken    = errors.New("name_taken")
	ErrInventoryGroup        = errors.New("group_id_invalid")
	ErrInventoryConflict     = errors.New("inventory is not locally editable")
	ErrInventoryConfirmation = errors.New("confirmation_required")
	ErrInventoryBusy         = errors.New("server_busy")
	ErrInventoryJumpInUse    = errors.New("jump_in_use")
)

type InventoryValidation struct{ Code validate.Code }

func (e *InventoryValidation) Error() string { return string(e.Code) }

type InventoryServer struct {
	validate.ServerInput
	ID               int64   `json:"id,string"`
	GroupID          *int64  `json:"group_id,string"`
	Status           string  `json:"status"`
	MaintenanceUntil *string `json:"maintenance_until"`
	InventoryOnly    bool    `json:"inventory_only"`
}
type InventoryFilter struct {
	GroupID                     int64
	Country, Tag, Status, Query string
}

// A marker issued in the creating transaction distinguishes a deliberately
// offline card from an existing managed row, even when both are "unknown".
// Check operational dependencies and the explicit inactive draft shape in SQL;
// never load private key material into the catalog projection.
const localInventoryRow = `(EXISTS(SELECT 1 FROM meta m WHERE m.key='inventory.card.'||s.id AND m.value='v1')
 AND s.host_key_fingerprint='' AND s.host_key_type='' AND s.host_key_pinned_at='' AND s.status IN ('offline','unknown')
 OR EXISTS(SELECT 1 FROM meta m WHERE m.key='inventory.card.'||s.id AND m.value='v2')
 AND s.host_key_fingerprint<>'' AND s.host_key_type<>'' AND s.host_key_pinned_at<>'' AND s.status IN ('offline','unknown','host_key_mismatch'))

 AND s.privilege_mode='none' AND s.terminal_enabled=0 AND s.exporter_state='none' AND s.exporter_version=''
 AND s.jump_server_id IS NULL
 AND s.os_id='' AND s.os_version='' AND s.kernel='' AND s.arch=''
 AND (s.last_error='' OR (s.status='host_key_mismatch' AND s.last_error='host_key_mismatch') OR (s.status='offline' AND s.last_error='dns_unreachable')) AND s.last_seen_at=''
 AND (NOT EXISTS(SELECT 1 FROM meta m WHERE m.key='inventory.access.'||s.id)
 OR (s.host_key_fingerprint<>'' AND EXISTS(SELECT 1 FROM meta m WHERE m.key='inventory.access.'||s.id AND servox_access_observation_valid(m.value)=1)))
 AND ((NOT EXISTS(SELECT 1 FROM server_credential c WHERE c.server_id=s.id)
  AND NOT EXISTS(SELECT 1 FROM meta m WHERE m.key='inventory.key.'||s.id))
 OR (s.host_key_fingerprint<>'' AND EXISTS(SELECT 1 FROM meta m WHERE m.key='inventory.key.'||s.id AND m.value='local-v1')
  AND EXISTS(SELECT 1 FROM server_credential c WHERE c.server_id=s.id AND c.rotate_after='' AND c.prev_public_key=''
    AND servox_service_key_public_valid(c.public_key,c.created_at)=1 AND length(c.private_key_enc)=99 AND substr(c.private_key_enc,1,3)='v1:' AND substr(c.private_key_enc,4) NOT GLOB '*[^A-Za-z0-9+/]*')))
 AND NOT EXISTS(SELECT 1 FROM server b WHERE b.jump_server_id=s.id)
 AND NOT EXISTS(SELECT 1 FROM host_check h WHERE h.server_id=s.id)
 AND NOT EXISTS(SELECT 1 FROM docker_state d WHERE d.server_id=s.id)
 AND NOT EXISTS(SELECT 1 FROM variable v WHERE v.scope_type='server' AND v.scope_id=s.id)
 AND NOT EXISTS(SELECT 1 FROM metric_policy p WHERE p.scope_type='server' AND p.scope_id=s.id)`

const protectedInventoryGroup = `SELECT EXISTS(SELECT 1 FROM server s WHERE s.group_id=?1 AND NOT (` + localInventoryRow + `))
 OR EXISTS(SELECT 1 FROM variable v WHERE v.scope_type='group' AND v.scope_id=?1)
 OR EXISTS(SELECT 1 FROM metric_policy p WHERE p.scope_type='group' AND p.scope_id=?1)`

// The catalog reports the stored enum, never a new live connectivity claim.
const inventoryStatus = `s.status`
const inventoryFields = `s.id,s.name,s.host,s.port,s.group_id,s.country,s.description,` + inventoryStatus + `,
 NULLIF(s.maintenance_until,''),(SELECT json_group_array(tag ORDER BY tag) FROM server_tag t WHERE t.server_id=s.id),(` + localInventoryRow + `)`
const inventoryColumns = `SELECT ` + inventoryFields + ` FROM server s`
const inventoryDetailColumns = `SELECT ` + inventoryFields + `, s.os_id,s.os_version,s.kernel,s.arch,s.created_at,s.updated_at,s.host_key_fingerprint,s.host_key_type,s.host_key_pinned_at,COALESCE((SELECT m.value FROM meta m WHERE m.key='inventory.access.'||s.id),''),COALESCE((SELECT m.value FROM meta m WHERE m.key='inventory.facts.'||s.id),'') FROM server s`
const catalogWhere = ` WHERE (?1=0 OR s.group_id=?1) AND (?2='' OR s.country=?2)
 AND (?3='' OR EXISTS(SELECT 1 FROM server_tag t WHERE t.server_id=s.id AND t.tag=?3))
 AND (?4='' OR ` + inventoryStatus + `=?4) AND (?5='' OR instr(servox_fold(s.name),?5)>0 OR instr(servox_fold(s.host),?5)>0)`

func scanInventory(row scanner) (InventoryServer, error) {
	return scanInventoryRow(row, nil)
}
func scanInventoryRow(row scanner, detail *InventoryDetail) (InventoryServer, error) {
	var s InventoryServer
	var tags string
	fields := []any{&s.ID, &s.Name, &s.Host, &s.Port, &s.GroupID, &s.Country, &s.Description, &s.Status, &s.MaintenanceUntil, &tags, &s.InventoryOnly}
	var created, updated, observation, factsRaw string
	if detail != nil {
		facts := &detail.RecordedFacts
		fields = append(fields, &facts.OSID, &facts.OSVersion, &facts.Kernel, &facts.Arch, &created, &updated, &detail.HostKey.Fingerprint, &detail.HostKey.KeyType, &detail.HostKey.PinnedAt, &observation, &factsRaw)
	}
	e := row.Scan(fields...)
	if errors.Is(e, sql.ErrNoRows) {
		return s, ErrInventoryNotFound
	}
	if e != nil {
		return s, e
	}
	var stored []string
	if e = json.Unmarshal([]byte(tags), &stored); e != nil {
		return s, e
	}
	s.Tags = []string{}
	for _, v := range stored {
		if tag, c := validate.Tag(v); c == "" {
			s.Tags = append(s.Tags, tag)
		}
	}
	if detail != nil && s.InventoryOnly {
		detail.EndpointRevision = endpointRevision(s.ID, s.Name, s.Host, s.Port, created, updated, detail.HostKey)
		detail.LastAccessCheck = parseAccessObservation(observation)
		if detail.HostKey.Fingerprint != "" && s.Status != "host_key_mismatch" {
			f := parseLocalFacts(factsRaw, factsBinding(s.ID, s.Host, s.Port, created, detail.HostKey))
			detail.RecordedFacts = f.RecordedFacts
			detail.RecordedFactsAt = f.At
		}
	}
	if detail != nil && !s.InventoryOnly {
		detail.HostKey = HostKeyPin{}
	}
	if detail != nil && s.InventoryOnly && !validPin(detail.HostKey) {
		return InventoryServer{}, ErrInventoryConflict
	}
	s.Name = validate.SafeDisplay(s.Name)
	s.Host = validate.SafeDisplay(s.Host)
	s.Description = validate.SafeDisplay(s.Description)
	if !validate.Country(s.Country) {
		s.Country = ""
	}
	if s.MaintenanceUntil != nil {
		if _, e = time.Parse(time.RFC3339Nano, *s.MaintenanceUntil); e != nil {
			s.MaintenanceUntil = nil
		}
	}
	return s, nil
}

// Only the detail route reads the narrow historical fields. Raw diagnostics,
// credential data and live connectivity never belong to this projection.
func (t *AuthTx) InventoryDetail(id int64) (InventoryDetail, error) {
	var v InventoryDetail
	rec, e := scanInventoryRow(t.db.QueryRowContext(t.ctx, inventoryDetailColumns+" WHERE s.id=?", id), &v)
	if e != nil {
		return InventoryDetail{}, e
	}
	v.InventoryServer = rec
	v.JumpTopology, e = t.InventoryJumpTopology(id)
	if e != nil {
		return InventoryDetail{}, e
	}
	v.RecordedFacts.OSID = validate.RecordedFact("os_id", v.RecordedFacts.OSID)
	v.RecordedFacts.OSVersion = validate.RecordedFact("os_version", v.RecordedFacts.OSVersion)
	v.RecordedFacts.Kernel = validate.RecordedFact("kernel", v.RecordedFacts.Kernel)
	v.RecordedFacts.Arch = validate.RecordedFact("arch", v.RecordedFacts.Arch)
	return v, nil
}

// Unlike the display projection, return the original address; stripping a
// hidden character must never turn a stored invalid host into a dial target.
func (t *AuthTx) InventoryHostKeyTarget(id int64) (HostKeyTarget, error) {
	var v HostKeyTarget
	var local bool
	e := t.db.QueryRowContext(t.ctx, "SELECT s.name,s.host,s.port,s.created_at,s.updated_at,s.host_key_fingerprint,s.host_key_type,s.host_key_pinned_at,("+localInventoryRow+"),s.status,s.last_error,EXISTS(SELECT 1 FROM meta m WHERE m.key='inventory.key.'||s.id) FROM server s WHERE s.id=?", id).Scan(&v.Name, &v.Host, &v.Port, &v.CreatedAt, &v.UpdatedAt, &v.Pin.Fingerprint, &v.Pin.KeyType, &v.Pin.PinnedAt, &local, &v.Status, &v.LastError, &v.HasDraft)
	if errors.Is(e, sql.ErrNoRows) {
		return HostKeyTarget{}, ErrInventoryNotFound
	}
	if e != nil {
		return HostKeyTarget{}, e
	}
	if !local || !validPin(v.Pin) {
		return HostKeyTarget{}, ErrInventoryConflict
	}
	v.Revision = endpointRevision(id, v.Name, v.Host, v.Port, v.CreatedAt, v.UpdatedAt, v.Pin)
	return v, nil
}

// InventoryCardExists resolves an already committed numeric card for an
// authorized failure audit, without projecting any card or credential fields.
func (t *AuthTx) InventoryCardExists(id int64) (bool, error) {
	var exists bool
	e := t.db.QueryRowContext(t.ctx, "SELECT EXISTS(SELECT 1 FROM server WHERE id=?)", id).Scan(&exists)
	return exists, e
}

func (t *AuthTx) InventoryServer(id int64) (InventoryServer, error) {
	return scanInventory(t.db.QueryRowContext(t.ctx, inventoryColumns+" WHERE s.id=?", id))
}
func (t *AuthTx) InventoryServers(f InventoryFilter, p Page) ([]InventoryServer, int, error) {
	args := []any{f.GroupID, f.Country, f.Tag, f.Status, folded(f.Query)}
	var n int
	if e := t.db.QueryRowContext(t.ctx, "SELECT count(*) FROM server s"+catalogWhere, args...).Scan(&n); e != nil {
		return nil, 0, e
	}
	rows, e := t.db.QueryContext(t.ctx, inventoryColumns+catalogWhere+" ORDER BY servox_fold(s.name),s.id LIMIT ?6 OFFSET ?7", append(args, p.Limit, p.Offset)...)
	if e != nil {
		return nil, 0, e
	}
	defer func() { _ = rows.Close() }()
	items := []InventoryServer{}
	for rows.Next() {
		v, e := scanInventory(rows)
		if e != nil {
			return nil, 0, e
		}
		items = append(items, v)
	}
	return items, n, rows.Err()
}

// A local revision may not be reused, even when two explicit operations
// share a clock tick or the wall clock moves backwards.
func nextInventoryTimestamp(previous string, now time.Time) (string, error) {
	updated, e := time.Parse(time.RFC3339Nano, previous)
	if e != nil {
		return "", ErrInventoryConflict
	}
	if !now.After(updated) {
		now = updated.Add(time.Nanosecond)
	}
	return stamp(now), nil
}

func (t *AuthTx) SaveInventoryServer(id int64, in validate.ServerInput, group *int64, now time.Time) (InventoryServer, error) {
	var zero InventoryServer
	var old HostKeyTarget
	if id != 0 {
		var e error
		old, e = t.InventoryHostKeyTarget(id)
		if e != nil {
			return zero, e
		}
	}
	m, c := validate.Server(in)
	if c != "" {
		return zero, &InventoryValidation{c}
	}
	if old.Pin.Fingerprint != "" && (m.Host != old.Host || m.Port != old.Port) {
		return zero, ErrInventoryConflict
	}
	var taken bool
	if e := t.db.QueryRowContext(t.ctx, "SELECT EXISTS(SELECT 1 FROM server WHERE servox_fold(name)=? AND id<>?)", folded(m.Name), id).Scan(&taken); e != nil {
		return zero, e
	}
	if taken {
		return zero, ErrInventoryNameTaken
	}
	if group != nil {
		var exists bool
		if e := t.db.QueryRowContext(t.ctx, "SELECT EXISTS(SELECT 1 FROM server_group WHERE id=?)", *group).Scan(&exists); e != nil {
			return zero, e
		}
		if !exists {
			return zero, ErrInventoryGroup
		}
	}
	at := stamp(now)
	if id != 0 {
		var e error
		at, e = nextInventoryTimestamp(old.UpdatedAt, now)
		if e != nil {
			return zero, e
		}
	}
	if id == 0 {
		e := t.db.QueryRowContext(t.ctx, `INSERT INTO server(name,host,port,group_id,country,description,status,last_error,privilege_mode,jump_server_id,host_key_type,host_key_fingerprint,host_key_pinned_at,os_id,os_version,kernel,arch,exporter_state,exporter_version,terminal_enabled,maintenance_until,last_seen_at,created_at,updated_at)
  VALUES(?,?,?,?,?,?,'unknown','','none',NULL,'','','','','','','','none','',0,'','',?,?) RETURNING id`, m.Name, m.Host, m.Port, group, m.Country, m.Description, at, at).Scan(&id)
		if e != nil {
			return zero, e
		}
		if e = t.exec("INSERT INTO meta(key,value) VALUES(?,'v1')", "inventory.card."+strconv.FormatInt(id, 10)); e != nil {
			return zero, e
		}
	} else {
		if e := t.exec("UPDATE server SET name=?,host=?,port=?,group_id=?,country=?,description=?,updated_at=? WHERE id=?", m.Name, m.Host, m.Port, group, m.Country, m.Description, at, id); e != nil {
			return zero, e
		}
		if e := t.exec("DELETE FROM server_tag WHERE server_id=?", id); e != nil {
			return zero, e
		}
	}
	for _, tag := range m.Tags {
		if e := t.exec("INSERT INTO server_tag(server_id,tag) VALUES(?,?)", id, tag); e != nil {
			return zero, e
		}
	}
	return t.InventoryServer(id)
}
func (t *AuthTx) SetInventoryMaintenance(id int64, until string, now time.Time) (InventoryServer, error) {
	row, e := t.InventoryHostKeyTarget(id)
	if e != nil {
		return InventoryServer{}, e
	}
	return t.setInventoryMaintenance(id, row, until, now)
}
func (t *AuthTx) setInventoryMaintenance(id int64, row HostKeyTarget, until string, now time.Time) (InventoryServer, error) {
	updated, e := nextInventoryTimestamp(row.UpdatedAt, now)
	if e != nil {
		return InventoryServer{}, e
	}
	if e := t.exec("UPDATE server SET maintenance_until=?,updated_at=? WHERE id=?", until, updated, id); e != nil {
		return InventoryServer{}, e
	}
	return t.InventoryServer(id)
}
func (t *AuthTx) ForgetInventoryServer(id int64, confirmed string) error {
	s, e := t.InventoryServer(id)
	if e != nil {
		return e
	}
	if s.Name != confirmed {
		return ErrInventoryConfirmation
	}
	inUse, e := t.HasJumpDependents(id)
	if e != nil {
		return e
	}
	if inUse {
		return ErrInventoryJumpInUse
	}
	if !s.InventoryOnly {
		return ErrInventoryConflict
	}
	// The canonical target SELECT validates the same public wire/date and
	// inactive marker/credential shape used by the projection. This transaction
	// owns the committed snapshot; forgetting needs no second public-key read.
	if _, e = t.InventoryHostKeyTarget(id); e != nil {
		return e
	}
	var busy bool
	if e = t.db.QueryRowContext(t.ctx, `SELECT EXISTS(SELECT 1 FROM job_run WHERE server_id=?1 AND status IN ('queued','running','unknown'))
 OR EXISTS(SELECT 1 FROM terminal_session WHERE server_id=?1 AND ended_at='') OR EXISTS(SELECT 1 FROM alert WHERE server_id=?1 AND state='firing')`, id).Scan(&busy); e != nil {
		return e
	}
	if busy {
		return ErrInventoryBusy
	}
	if e = t.exec("DELETE FROM meta WHERE key IN (?,?,?,?,?,?)", "inventory.card."+strconv.FormatInt(id, 10), serviceKeyMarker(id), accessObservationMarker(id), factsMarker(id), serviceProofMarker(id), candidateAttemptMarker(id)); e != nil {
		return e
	}
	// Completed job/terminal records retain their immutable server_name; their
	// nullable FK is cleared by SQLite. Audit stores its own numeric reference.
	return t.exec("DELETE FROM server WHERE id=?", id)
}
