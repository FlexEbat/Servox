package store

import (
	"encoding/json"
	"errors"
	"servox/internal/validate"
	"strings"
	"testing"
	"time"
)

func TestRecordedFactsLocalIdentityAndInvalidation(t *testing.T) {
	db := newStore(t)
	now := time.Now().UTC()
	f := validate.HostFacts{OSID: "debian", OSVersion: "12", Kernel: "6.1.0-42-amd64", Arch: "x86_64"}
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		card, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "Local facts fixture", Host: "127.0.0.1", Port: 2200}, nil, now)
		if e != nil {
			return e
		}
		d, e := tx.InventoryDetail(card.ID)
		if e != nil {
			return e
		}
		if _, e = tx.RecordInventoryFacts(card.ID, d.EndpointRevision, f, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("unpinned observation accepted")
		}
		pin := HostKeyPin{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}
		if e = tx.AcceptHostKeyPin(card.ID, d.EndpointRevision, HostKeyPin{}, pin, now); e != nil {
			return e
		}
		d, e = tx.InventoryDetail(card.ID)
		if e != nil {
			return e
		}
		old := d.EndpointRevision
		result, e := tx.RecordInventoryFacts(card.ID, old, f, now)
		if e != nil || result.RecordedFacts != f || result.At == "" {
			t.Fatal("facts commit", e)
		}
		d, e = tx.InventoryDetail(card.ID)
		if e != nil || !d.InventoryOnly || d.Status != "unknown" || d.RecordedFacts != f || d.RecordedFactsAt != result.At || d.EndpointRevision == old {
			t.Fatal("wrong local historical projection", e)
		}
		if _, e = tx.RecordInventoryFacts(card.ID, old, f, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("stale observation accepted")
		}
		bad := f
		bad.Kernel = "fixture\x1bprivate"
		if _, e = tx.RecordInventoryFacts(card.ID, d.EndpointRevision, bad, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("unsafe storage accepted")
		}
		raw, e := tx.Meta(factsMarker(card.ID))
		if e != nil || raw == "" {
			t.Fatal("missing canonical marker")
		}
		if e = tx.SetMeta(factsMarker(card.ID), raw+" "); e != nil {
			return e
		}
		d, e = tx.InventoryDetail(card.ID)
		if e != nil || d.RecordedFacts != (RecordedFacts{}) || d.RecordedFactsAt != "" {
			t.Fatal("malformed marker displayed")
		}
		if e = tx.SetMeta(factsMarker(card.ID), raw); e != nil {
			return e
		}
		if _, e = tx.FlagHostKeyMismatch(card.ID, d.EndpointRevision); e != nil {
			return e
		}
		d, e = tx.InventoryDetail(card.ID)
		if e != nil || d.RecordedFactsAt != "" || d.RecordedFacts != (RecordedFacts{}) || d.Status != "host_key_mismatch" {
			t.Fatal("mismatch retained facts")
		}
		if _, e = tx.RecordInventoryFacts(card.ID, d.EndpointRevision, f, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("mismatch accepted facts")
		}
		if _, e = tx.ObserveHostKey(card.ID, d.EndpointRevision, pin.Fingerprint, pin.KeyType); e != nil {
			return e
		}
		d, e = tx.InventoryDetail(card.ID)
		if e != nil || d.RecordedFactsAt != "" {
			t.Fatal("old marker resurrected", e)
		}
		if _, e = tx.RecordInventoryFacts(card.ID, d.EndpointRevision, f, now); e != nil {
			return e
		}
		d, e = tx.InventoryDetail(card.ID)
		if e != nil {
			return e
		}
		if e = tx.AcceptHostKeyPin(card.ID, d.EndpointRevision, pin, pin, now.Add(time.Second)); e != nil {
			return e
		}
		d, e = tx.InventoryDetail(card.ID)
		if e != nil || d.RecordedFactsAt != "" {
			t.Fatal("repin retained facts", e)
		}
		if _, e = tx.RecordInventoryFacts(card.ID, d.EndpointRevision, f, now); e != nil {
			return e
		}
		if e = tx.ForgetInventoryServer(card.ID, card.Name); e != nil {
			return e
		}
		raw, e = tx.Meta(factsMarker(card.ID))
		if e != nil || raw != "" {
			t.Fatal("forget retained observation")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestRecordedFactsProjectionAndTransactionalFaults(t *testing.T) {
	now := time.Now().UTC()
	f := validate.HostFacts{OSID: "debian", OSVersion: "12", Kernel: "6.1.0-42-amd64", Arch: "x86_64"}
	r := localFacts{Binding: "fixture", FactsResult: FactsResult{RecordedFacts: f, At: stamp(now)}}
	b, _ := json.Marshal(r)
	if got := parseLocalFacts(string(b), "fixture"); got != r.FactsResult {
		t.Fatal("valid binding refused")
	}
	for _, raw := range []string{"", strings.Repeat("x", 1025), "{", strings.Replace(string(b), "fixture", "different", 1), strings.Replace(string(b), "debian", "bad", 1), strings.Replace(string(b), r.At, "bad", 1), strings.Replace(string(b), r.At, "0000-01-01T00:00:00.000000000Z", 1), strings.Replace(string(b), r.At, now.Format(time.RFC3339), 1), string(b) + " "} {
		if got := parseLocalFacts(raw, "fixture"); got != (FactsResult{}) {
			t.Fatal("malformed or unrelated facts visible")
		}
	}
	for _, mode := range []string{"meta insert", "timestamp update", "mismatch delete", "repin delete", "bad timestamp", "missing", "named"} {
		t.Run(mode, func(t *testing.T) {
			db := newStore(t)
			var d InventoryDetail
			var id int64
			pin := HostKeyPin{Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", KeyType: "ssh-ed25519"}
			host := "127.0.0.1"
			if mode == "named" {
				host = "fixture.example"
			}
			if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				v, e := tx.SaveInventoryServer(0, validate.ServerInput{Name: "Fixture", Host: host, Port: 2200}, nil, now)
				if e != nil {
					return e
				}
				id = v.ID
				d, e = tx.InventoryDetail(id)
				if e != nil {
					return e
				}
				if e = tx.AcceptHostKeyPin(id, d.EndpointRevision, HostKeyPin{}, pin, now); e != nil {
					return e
				}
				d, e = tx.InventoryDetail(id)
				return e
			}); e != nil {
				t.Fatal(e)
			}
			if mode == "mismatch delete" || mode == "repin delete" {
				if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
					if _, e := tx.RecordInventoryFacts(id, d.EndpointRevision, f, now); e != nil {
						return e
					}
					var e error
					d, e = tx.InventoryDetail(id)
					return e
				}); e != nil {
					t.Fatal(e)
				}
			}
			if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				switch mode {
				case "meta insert":
					return tx.exec("CREATE TRIGGER refusal BEFORE INSERT ON meta WHEN NEW.key LIKE 'inventory.facts.%' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END")
				case "timestamp update":
					return tx.exec("CREATE TRIGGER refusal BEFORE UPDATE OF updated_at ON server BEGIN SELECT RAISE(ABORT,'fixture refusal'); END")
				case "mismatch delete", "repin delete":
					return tx.exec("CREATE TRIGGER refusal BEFORE DELETE ON meta WHEN OLD.key LIKE 'inventory.facts.%' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END")
				case "bad timestamp":
					return tx.exec("UPDATE server SET updated_at='invalid' WHERE id=?", id)
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
			e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				switch mode {
				case "mismatch delete":
					_, e := tx.FlagHostKeyMismatch(id, d.EndpointRevision)
					return e
				case "repin delete":
					return tx.AcceptHostKeyPin(id, d.EndpointRevision, pin, pin, now)
				case "bad timestamp":
					v, e := tx.InventoryDetail(id)
					if e != nil {
						return e
					}
					_, e = tx.RecordInventoryFacts(id, v.EndpointRevision, f, now)
					return e
				case "missing":
					_, e := tx.RecordInventoryFacts(999, d.EndpointRevision, f, now)
					return e
				default:
					_, e := tx.RecordInventoryFacts(id, d.EndpointRevision, f, now)
					return e
				}
			})
			if e == nil {
				t.Fatal("fixture refusal not propagated")
			}
			if e = db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				v, e := tx.InventoryDetail(id)
				if e != nil {
					return e
				}
				if v.RecordedFacts != d.RecordedFacts || v.RecordedFactsAt != d.RecordedFactsAt || v.Status != d.Status {
					t.Fatal("partial write escaped rollback")
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
		})
	}
}
