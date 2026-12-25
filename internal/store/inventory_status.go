package store

import (
	"database/sql/driver"
	"strconv"
	"strings"
	"time"

	"modernc.org/sqlite"
)

// A local observation is not managed connectivity or a scheduled check.
type localObservation uint8

const (
	identityMatched localObservation = iota
	identityMismatch
	dnsUnavailable
	accessAccepted
)

type localState struct{ status, failure string }

func (row HostKeyTarget) observationState() localState {
	return localState{row.Status, row.LastError}
}

// Central transition table for the currently supported local events. Signed
// key evidence can resolve mismatch, DNS cannot erase it, and even verified
// authentication does not establish an online/prepared server.
func nextLocalState(s localState, event localObservation) localState {
	switch event {
	case identityMismatch:
		return localState{"host_key_mismatch", "host_key_mismatch"}
	case identityMatched:
		if s.status == "host_key_mismatch" || (s.status == "offline" && s.failure == "dns_unreachable") {
			return localState{status: "unknown"}
		}
	case dnsUnavailable:
		if s.status == "unknown" || s.status == "offline" {
			return localState{"offline", "dns_unreachable"}
		}
	case accessAccepted:
		return localState{status: "unknown"}
	}
	return s
}

func (t *AuthTx) observeLocalState(id int64, row HostKeyTarget, event localObservation) (bool, error) {
	before := row.observationState()
	after := nextLocalState(before, event)
	if before == after {
		return false, nil
	}
	if event == identityMismatch {
		if e := t.ClearCandidateProof(id); e != nil {
			return false, e
		}
		if e := t.exec("DELETE FROM meta WHERE key IN (?,?)", factsMarker(id), serviceProofMarker(id)); e != nil {
			return false, e
		}
	}
	e := t.exec("UPDATE server SET status=?,last_error=? WHERE id=?", after.status, after.failure, id)
	return e == nil && before.status != "host_key_mismatch" && after.status == "host_key_mismatch", e
}

// AccessObservation is a fixed historical outcome bound to the current pin.
// An unconfirmed check is not evidence that the peer refused authentication.
type AccessObservation struct {
	State string `json:"state"`
	At    string `json:"at"`
}

func accessObservationMarker(id int64) string {
	return "inventory.access." + strconv.FormatInt(id, 10)
}

func parseAccessObservation(raw string) AccessObservation {
	state, at, ok := strings.Cut(raw, ":")
	if !ok || (state != "verified" && state != "unconfirmed") {
		return AccessObservation{}
	}
	parsed, e := time.Parse(stampLayout, at)
	if e != nil || parsed.Year() < 1 || stamp(parsed) != at {
		return AccessObservation{}
	}
	return AccessObservation{state, at}
}

func init() {
	sqlite.MustRegisterDeterministicScalarFunction("servox_access_observation_valid", 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		raw, ok := args[0].(string)
		if ok && parseAccessObservation(raw).State != "" {
			return int64(1), nil
		}
		return int64(0), nil
	})
}

// RecordAccessOutcome is invoked after reauthorization of a bounded manual
// attempt. A negative result might be a lost transport, unsupported method,
// incomplete authentication, or an actual rejection. Never count it as a
// proven refusal or change the availability/identity status on that basis.
func (t *AuthTx) RecordAccessOutcome(id int64, revision string, accepted bool, now time.Time) error {
	row, e := t.InventoryHostKeyTarget(id)
	if e != nil {
		return e
	}
	if row.Revision != revision || row.Pin.Fingerprint == "" {
		return ErrInventoryConflict
	}
	state := "unconfirmed"
	if accepted {
		state = "verified"
	}
	raw := state + ":" + stamp(now)
	if parseAccessObservation(raw).State == "" {
		return ErrInventoryConflict
	}
	if accepted {
		if _, e = t.observeLocalState(id, row, accessAccepted); e != nil {
			return e
		}
	}
	return t.SetMeta(accessObservationMarker(id), raw)
}
