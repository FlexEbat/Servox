package store

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"servox/internal/secrets"
)

func stagedCandidate(t *testing.T, tx *AuthTx, name string, key secrets.Secret, now time.Time) (InventoryDetail, ServiceKeyDraft, ServiceCandidate, CandidateExpectation) {
	t.Helper()
	card := pinnedKeyCard(t, tx, name, now)
	draft, e := tx.IssueServiceKeyDraft(card.ID, card.EndpointRevision, name, key, now)
	if e != nil {
		t.Fatal(e)
	}
	want := CandidateExpectation{Revision: draft.EndpointRevision, Name: name, CurrentFingerprint: draft.Fingerprint}
	if e = tx.IssueServiceCandidate(card.ID, want, key, now); e != nil {
		t.Fatal(e)
	}
	candidate, e := tx.ServiceCandidate(card.ID, "", now)
	if e != nil {
		t.Fatal(e)
	}
	want.Revision = candidate.EndpointRevision
	want.CandidateFingerprint = candidate.Fingerprint
	return card, draft, candidate, want
}

func TestServiceCandidateProofPromotionAndDiscard(t *testing.T) {
	db, key, now := newStore(t), fixtureKey(t), time.Unix(100, 0).UTC()
	scope := strings.Repeat("a", 64)
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		a, current, candidate, want := stagedCandidate(t, tx, "First candidate", key, now)
		b, _, other, _ := stagedCandidate(t, tx, "Second candidate", key, now)
		if candidate.Fingerprint == current.Fingerprint || candidate.Fingerprint == other.Fingerprint || candidate.State != "local_only" {
			t.Fatal("independent candidate missing")
		}
		if _, e := tx.DiscardServiceKeyDraft(a.ID, want.Revision, a.Name, current.Fingerprint, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("current discard allowed", e)
		}
		if e := tx.PromoteServiceCandidate(a.ID, want, scope, key, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("unproved promotion", e)
		}
		var held []byte
		if e := tx.WithCandidateProofSeed(a.ID, want, key, func(seed secrets.Secret) error { held = seed.Reveal(); return nil }); e != nil {
			return e
		}
		if !bytes.Equal(held, make([]byte, 32)) {
			t.Fatal("seed retained")
		}
		if e := tx.RecordCandidateProof(a.ID, want, scope, false, now); e != nil {
			return e
		}
		v, e := tx.ServiceCandidate(a.ID, scope, now)
		if e != nil {
			return e
		}
		if v.LastProof == nil || v.LastProof.Outcome != "unconfirmed" || v.PromoteAvailable {
			t.Fatal("unconfirmed promoted")
		}
		want.Revision = v.EndpointRevision
		if e = tx.RecordCandidateProof(a.ID, want, scope, true, now); e != nil {
			return e
		}
		v, e = tx.ServiceCandidate(a.ID, scope, now)
		if e != nil {
			return e
		}
		if !v.PromoteAvailable || v.LastProof == nil {
			t.Fatal("proof not available")
		}
		want.Revision = v.EndpointRevision
		for _, c := range []struct {
			scope string
			at    time.Time
		}{{strings.Repeat("b", 64), now}, {scope, now.Add(-time.Second)}, {scope, now.Add(5*time.Minute + time.Nanosecond)}} {
			if e = tx.PromoteServiceCandidate(a.ID, want, c.scope, key, c.at); !errors.Is(e, ErrInventoryConflict) {
				t.Fatal("wrong scope or time allowed", e)
			}
		}
		wrong := want
		wrong.CandidateFingerprint = other.Fingerprint
		if e = tx.PromoteServiceCandidate(a.ID, wrong, scope, key, now); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal("cross-card promotion allowed", e)
		}
		if _, e = tx.FlagHostKeyMismatch(a.ID, want.Revision); e != nil {
			return e
		}
		if _, e = tx.ObserveHostKey(a.ID, want.Revision, a.HostKey.Fingerprint, a.HostKey.KeyType); e != nil {
			return e
		}
		v, e = tx.ServiceCandidate(a.ID, scope, now)
		if e != nil {
			return e
		}
		if v.LastProof != nil || v.PromoteAvailable {
			t.Fatal("mismatch proof resurrected")
		}
		if e = tx.RecordCandidateProof(a.ID, want, scope, true, now); e != nil {
			return e
		}
		v, e = tx.ServiceCandidate(a.ID, scope, now)
		if e != nil {
			return e
		}
		want.Revision = v.EndpointRevision
		var original string
		if e = tx.db.QueryRowContext(tx.ctx, "SELECT private_key_enc FROM server_credential_candidate WHERE server_id=?", a.ID).Scan(&original); e != nil {
			return e
		}
		if e = tx.PromoteServiceCandidate(a.ID, want, scope, key, now); e != nil {
			return e
		}
		after, e := tx.ServiceKeyDraft(a.ID)
		if e != nil {
			return e
		}
		if after.PublicKey != candidate.PublicKey || after.CreatedAt != candidate.CreatedAt || after.EndpointRevision == want.Revision {
			t.Fatal("new identity not promoted")
		}
		if e = tx.WithServiceProofSeed(a.ID, after.EndpointRevision, after.Fingerprint, key, func(seed secrets.Secret) error {
			if !serviceProofSeedMatches(seed, candidate.PublicKey) {
				t.Fatal("different candidate seed")
			}
			return nil
		}); e != nil {
			return e
		}
		var rebound string
		if e = tx.db.QueryRowContext(tx.ctx, "SELECT private_key_enc FROM server_credential WHERE server_id=?", a.ID).Scan(&rebound); e != nil {
			return e
		}
		if original == rebound {
			t.Fatal("ciphertext copied unchanged")
		}
		if secret, e := secrets.Open(key, candidatePurpose, a.ID, rebound); e == nil {
			secret.Wipe()
			t.Fatal("candidate AAD accepted promoted seed")
		}
		blank, e := tx.ServiceCandidate(a.ID, scope, now)
		if e != nil {
			return e
		}
		if blank.State != "absent" || blank.CurrentFingerprint != candidate.Fingerprint || blank.LastProof != nil {
			t.Fatal("candidate not cleared")
		}
		if e = tx.ForgetInventoryServer(b.ID, b.Name); e != nil {
			return e
		}
		var count int
		if e = tx.db.QueryRowContext(tx.ctx, "SELECT count(*) FROM server_credential_candidate").Scan(&count); e != nil {
			return e
		}
		if count != 0 {
			t.Fatal("forget retained candidate")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestServiceCandidateMalformedBindingAndSeed(t *testing.T) {
	for _, mode := range []string{"candidate seed swap", "current seed swap", "candidate current AAD", "wrong base", "malformed public", "duplicate current", "wrong binding", "wrong proof binding", "stale revision", "wrong name", "wrong candidate"} {
		t.Run(mode, func(t *testing.T) {
			db, key, now := newStore(t), fixtureKey(t), time.Unix(100, 0).UTC()
			scope := strings.Repeat("a", 64)
			if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				a, current, _, want := stagedCandidate(t, tx, "First candidate", key, now)
				b, _, other, _ := stagedCandidate(t, tx, "Second candidate", key, now)
				if e := tx.RecordCandidateProof(a.ID, want, scope, true, now); e != nil {
					return e
				}
				v, e := tx.ServiceCandidate(a.ID, scope, now)
				if e != nil {
					return e
				}
				want.Revision = v.EndpointRevision
				switch mode {
				case "candidate seed swap":
					e = tx.exec("UPDATE server_credential_candidate SET private_key_enc=(SELECT private_key_enc FROM server_credential_candidate WHERE server_id=?) WHERE server_id=?", b.ID, a.ID)
				case "current seed swap":
					e = tx.exec("UPDATE server_credential SET private_key_enc=(SELECT private_key_enc FROM server_credential WHERE server_id=?) WHERE server_id=?", b.ID, a.ID)
				case "candidate current AAD":
					e = tx.exec("UPDATE server_credential_candidate SET private_key_enc=(SELECT private_key_enc FROM server_credential WHERE server_id=?) WHERE server_id=?", a.ID, a.ID)
				case "wrong base":
					e = tx.exec("UPDATE server_credential_candidate SET base_fingerprint=? WHERE server_id=?", other.Fingerprint, a.ID)
				case "malformed public":
					e = tx.exec("UPDATE server_credential_candidate SET public_key=? WHERE server_id=?", serviceKeyPrefix+strings.Repeat("A", 68), a.ID)
				case "duplicate current":
					e = tx.exec("UPDATE server_credential_candidate SET public_key=? WHERE server_id=?", current.PublicKey, a.ID)
				case "wrong binding":
					e = tx.exec("UPDATE server_credential_candidate SET binding=? WHERE server_id=?", strings.Repeat("b", 64), a.ID)
				case "wrong proof binding":
					e = tx.exec("UPDATE server_credential_candidate SET proof_binding=? WHERE server_id=?", strings.Repeat("b", 64), a.ID)
				case "stale revision":
					want.Revision = strings.Repeat("b", 64)
				case "wrong name":
					want.Name = "Other"
				case "wrong candidate":
					want.CandidateFingerprint = other.Fingerprint
				}
				if e != nil {
					return e
				}
				if e = tx.PromoteServiceCandidate(a.ID, want, scope, key, now); !errors.Is(e, ErrInventoryConflict) && !errors.Is(e, ErrInventoryConfirmation) {
					t.Fatal("invalid promotion accepted", e)
				}
				after, e := tx.ServiceKeyDraft(a.ID)
				if e != nil {
					return e
				}
				if after.Fingerprint != current.Fingerprint {
					t.Fatal("old public changed")
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestServiceCandidateStatementFaultsPreserveCurrentAndCandidate(t *testing.T) {
	// Each real statement is executed once successfully, then independently
	// refused at the driver boundary. The transaction must leave both rows and
	// the server revision unchanged; no failing statement may masquerade as success.
	for _, operation := range []string{"issue", "discard", "proof", "promote", "sign", "read", "current discard", "mismatch"} {
		t.Run(operation, func(t *testing.T) {
			run := func(failAt int) (int, error) {
				t.Helper()
				active := false
				seen := 0
				db := AuthFaultFixture(t, func(string) error {
					if active {
						seen++
						if seen == failAt {
							return errFixtureIO
						}
					}
					return nil
				})
				key := fixtureKey(t)
				scope := strings.Repeat("a", 64)
				now := time.Unix(100, 0).UTC()
				var card InventoryDetail
				var current ServiceKeyDraft
				var old ServiceCandidate
				var want CandidateExpectation
				if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
					if operation == "issue" || operation == "current discard" {
						card = pinnedKeyCard(t, tx, "Fault fixture", now)
						var e error
						current, e = tx.IssueServiceKeyDraft(card.ID, card.EndpointRevision, card.Name, key, now)
						if e != nil {
							return e
						}
						want = CandidateExpectation{Revision: current.EndpointRevision, Name: card.Name, CurrentFingerprint: current.Fingerprint}
						old, e = tx.ServiceCandidate(card.ID, scope, now)
						return e
					}
					card, current, old, want = stagedCandidate(t, tx, "Fault fixture", key, now)
					if operation == "promote" || operation == "mismatch" {
						if e := tx.RecordCandidateProof(card.ID, want, scope, true, now); e != nil {
							return e
						}
						var e error
						old, e = tx.ServiceCandidate(card.ID, scope, now)
						want.Revision = old.EndpointRevision
						return e
					}
					return nil
				}); e != nil {
					t.Fatal(e)
				}
				active = true
				err := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
					switch operation {
					case "issue":
						return tx.IssueServiceCandidate(card.ID, want, key, now)
					case "discard":
						return tx.DiscardServiceCandidate(card.ID, want, now)
					case "proof":
						return tx.RecordCandidateProof(card.ID, want, scope, true, now)
					case "promote":
						return tx.PromoteServiceCandidate(card.ID, want, scope, key, now)
					case "sign":
						return tx.WithCandidateProofSeed(card.ID, want, key, func(secrets.Secret) error { return nil })
					case "read":
						_, e := tx.ServiceCandidate(card.ID, scope, now)
						return e
					case "current discard":
						_, e := tx.DiscardServiceKeyDraft(card.ID, want.Revision, card.Name, current.Fingerprint, now)
						return e
					case "mismatch":
						_, e := tx.FlagHostKeyMismatch(card.ID, want.Revision)
						return e
					}
					return errors.New("unknown fixture scenario")
				})
				active = false
				if failAt > 0 {
					if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
						d, e := tx.ServiceKeyDraft(card.ID)
						if e != nil {
							return e
						}
						v, e := tx.ServiceCandidate(card.ID, scope, now)
						if e != nil {
							return e
						}
						if d.Fingerprint != current.Fingerprint || v.State != old.State || v.Fingerprint != old.Fingerprint || v.EndpointRevision != old.EndpointRevision || v.PromoteAvailable != old.PromoteAvailable {
							t.Fatal("partial state after failed statement", operation, failAt)
						}
						return nil
					}); e != nil {
						t.Fatal(e)
					}
				}
				return seen, err
			}
			n, e := run(0)
			if e != nil || n == 0 {
				t.Fatal("control failed", e, n)
			}
			for i := 1; i <= n; i++ {
				_, e = run(i)
				if !errors.Is(e, errFixtureIO) {
					t.Fatal("statement refusal lost", operation, i, e)
				}
			}
		})
	}
}

func TestServiceCandidateValidationAndRecoveryEdges(t *testing.T) {
	for _, mode := range []string{"absent current", "missing card", "unpinned", "invalid master", "duplicate insertion", "mismatch create", "bad issue timestamp", "bad discard timestamp", "bad proof timestamp", "bad promote timestamp", "stale discard", "stale proof", "stale sign", "mismatch proof", "mismatch sign", "invalid scope", "wrong public seed", "wrong proof date", "inconsistent proof shape", "cross-table duplicate"} {
		t.Run(mode, func(t *testing.T) {
			db := AuthFaultFixture(t, func(string) error { return nil })
			key := fixtureKey(t)
			now := time.Unix(100, 0).UTC()
			scope := strings.Repeat("a", 64)
			if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
				if mode == "missing card" {
					_, e := tx.ServiceCandidate(999, scope, now)
					if !errors.Is(e, ErrInventoryNotFound) {
						t.Fatal(e)
					}
					return nil
				}
				issue := mode == "absent current" || mode == "unpinned" || mode == "invalid master" || mode == "duplicate insertion" || mode == "mismatch create" || mode == "bad issue timestamp"
				var card InventoryDetail
				var current ServiceKeyDraft
				var want CandidateExpectation
				if issue {
					card = pinnedKeyCard(t, tx, "Refusal fixture", now)
					if mode == "absent current" {
						_, e := tx.ServiceCandidate(card.ID, scope, now)
						if !errors.Is(e, ErrInventoryConflict) {
							t.Fatal(e)
						}
						return nil
					}
					if mode == "unpinned" {
						if e := tx.exec("UPDATE server SET host_key_fingerprint='',host_key_type='',host_key_pinned_at='' WHERE id=?", card.ID); e != nil {
							return e
						}
						if e := tx.exec("UPDATE meta SET value='v1' WHERE key='inventory.card.'||?", card.ID); e != nil {
							return e
						}
						_, e := tx.ServiceCandidate(card.ID, scope, now)
						if !errors.Is(e, ErrInventoryConflict) {
							t.Fatal(e)
						}
						return nil
					}
					var e error
					current, e = tx.IssueServiceKeyDraft(card.ID, card.EndpointRevision, card.Name, key, now)
					if e != nil {
						return e
					}
					want = CandidateExpectation{Revision: current.EndpointRevision, Name: card.Name, CurrentFingerprint: current.Fingerprint}
				}
				if !issue {
					var candidate ServiceCandidate
					card, current, candidate, want = stagedCandidate(t, tx, "Refusal fixture", key, now)
					_ = candidate
				}
				var err error
				switch mode {
				case "invalid master":
					err = tx.IssueServiceCandidate(card.ID, want, secrets.Secret{}, now)
				case "duplicate insertion":
					row, rec, e := tx.candidateRecord(card.ID)
					if e != nil {
						return e
					}
					rec.PublicKey = current.PublicKey
					err = tx.insertServiceCandidate(card.ID, row, rec, "unused", stamp(now))
				case "mismatch create":
					if _, e := tx.FlagHostKeyMismatch(card.ID, want.Revision); e != nil {
						return e
					}
					err = tx.IssueServiceCandidate(card.ID, want, key, now)
				case "bad issue timestamp", "bad discard timestamp", "bad proof timestamp", "bad promote timestamp":
					if e := tx.exec("UPDATE server SET updated_at='invalid' WHERE id=?", card.ID); e != nil {
						return e
					}
					row, e := tx.InventoryHostKeyTarget(card.ID)
					if e != nil {
						return e
					}
					want.Revision = row.Revision
					switch mode {
					case "bad issue timestamp":
						err = tx.IssueServiceCandidate(card.ID, want, key, now)
					case "bad discard timestamp":
						err = tx.DiscardServiceCandidate(card.ID, want, now)
					case "bad proof timestamp":
						err = tx.RecordCandidateProof(card.ID, want, scope, true, now)
					case "bad promote timestamp":
						_, rec, e := tx.candidateRecord(card.ID)
						if e != nil {
							return e
						}
						obs := ServiceProofObservation{Outcome: "verified", CheckedAt: stamp(now)}
						if e = tx.exec("UPDATE server_credential_candidate SET proof_outcome='verified',proof_checked_at=?,proof_binding=?,proof_revision=? WHERE server_id=?", obs.CheckedAt, candidateProofBinding(rec, scope, row.Revision, obs), row.Revision, card.ID); e != nil {
							return e
						}
						err = tx.PromoteServiceCandidate(card.ID, want, scope, key, now)
					}
				case "stale discard":
					want.Revision = strings.Repeat("b", 64)
					err = tx.DiscardServiceCandidate(card.ID, want, now)
				case "stale proof":
					want.Revision = strings.Repeat("b", 64)
					err = tx.RecordCandidateProof(card.ID, want, scope, true, now)
				case "stale sign":
					want.Revision = strings.Repeat("b", 64)
					err = tx.WithCandidateProofSeed(card.ID, want, key, func(secrets.Secret) error { t.Fatal("stale signing"); return nil })
				case "mismatch proof", "mismatch sign":
					if _, e := tx.FlagHostKeyMismatch(card.ID, want.Revision); e != nil {
						return e
					}
					if mode == "mismatch proof" {
						err = tx.RecordCandidateProof(card.ID, want, scope, true, now)
					} else {
						err = tx.WithCandidateProofSeed(card.ID, want, key, func(secrets.Secret) error { t.Fatal("mismatch signing"); return nil })
					}
				case "invalid scope":
					err = tx.RecordCandidateProof(card.ID, want, "invalid", true, now)
				case "wrong public seed":
					secret := secrets.New(make([]byte, 32))
					defer secret.Wipe()
					enc, e := secrets.Seal(key, candidatePurpose, card.ID, secret)
					if e != nil {
						return e
					}
					if e = tx.exec("UPDATE server_credential_candidate SET private_key_enc=? WHERE server_id=?", enc, card.ID); e != nil {
						return e
					}
					err = tx.WithCandidateProofSeed(card.ID, want, key, func(secrets.Secret) error { t.Fatal("wrong derived public used"); return nil })
				case "wrong proof date":
					if e := tx.exec("UPDATE server_credential_candidate SET proof_outcome='verified',proof_checked_at=?,proof_binding=?,proof_revision=? WHERE server_id=?", strings.Repeat("x", 30), scope, scope, card.ID); e != nil {
						return e
					}
					_, err = tx.ServiceCandidate(card.ID, scope, now)
				case "inconsistent proof shape":
					if e := tx.exec("PRAGMA ignore_check_constraints=ON"); e != nil {
						return e
					}
					if e := tx.exec("UPDATE server_credential_candidate SET proof_binding=? WHERE server_id=?", scope, card.ID); e != nil {
						return e
					}
					_, err = tx.ServiceCandidate(card.ID, scope, now)
				case "cross-table duplicate":
					other, _, _, _ := stagedCandidate(t, tx, "Other local", key, now)
					v, e := tx.ServiceCandidate(card.ID, scope, now)
					if e != nil {
						return e
					}
					if e = tx.exec("UPDATE server_credential SET public_key=? WHERE server_id=?", v.PublicKey, other.ID); e != nil {
						return e
					}
					_, err = tx.ServiceCandidate(card.ID, scope, now)
				}
				if err == nil {
					t.Fatal("refusal accepted", mode)
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestServiceCandidateActualRekeyAndSeedIsolation(t *testing.T) {
	db, key, next, now := newStore(t), fixtureKey(t), fixtureKey(t), time.Unix(100, 0).UTC()
	if e := db.CheckKey(t.Context(), key); e != nil {
		t.Fatal(e)
	}
	var card InventoryDetail
	var current ServiceKeyDraft
	var candidate ServiceCandidate
	var want CandidateExpectation
	var seed []byte
	defer func() { clear(seed) }()
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		card, current, candidate, want = stagedCandidate(t, tx, "Rekey fixture", key, now)
		return tx.WithCandidateProofSeed(card.ID, want, key, func(v secrets.Secret) error { seed = append([]byte(nil), v.Reveal()...); return nil })
	}); e != nil {
		t.Fatal(e)
	}
	private := ed25519.NewKeyFromSeed(seed)
	defer clear(private)
	assertNoPlain := func() {
		t.Helper()
		for _, name := range []string{"main.db", "main.db-wal"} {
			data, e := os.ReadFile(filepath.Join(db.dir, name)) // #nosec G304 -- fixed filenames in this synthetic private store.
			if errors.Is(e, os.ErrNotExist) {
				continue
			}
			if e != nil {
				t.Fatal(e)
			}
			for _, needle := range [][]byte{seed, private, []byte(base64.StdEncoding.EncodeToString(seed)), []byte(hex.EncodeToString(seed))} {
				if bytes.Contains(data, needle) {
					t.Fatal("plaintext candidate in database")
				}
			}
		}
	}
	assertNoPlain()
	if _, e := db.Rekey(t.Context(), key, next, func(p string, i int64, v string) (string, error) { return secrets.Rewrap(key, next, p, i, v) }); e != nil {
		t.Fatal(e)
	}
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		if e := tx.WithCandidateProofSeed(card.ID, want, key, func(secrets.Secret) error { t.Fatal("old master read candidate after rekey"); return nil }); !errors.Is(e, ErrInventoryConflict) {
			t.Fatal(e)
		}
		if e := tx.WithCandidateProofSeed(card.ID, want, next, func(v secrets.Secret) error {
			if !bytes.Equal(v.Reveal(), seed) {
				t.Fatal("seed changed after rekey")
			}
			return nil
		}); e != nil {
			return e
		}
		d, e := tx.ServiceKeyDraft(card.ID)
		if e != nil {
			return e
		}
		if d.Fingerprint != current.Fingerprint {
			t.Fatal("current changed after rekey")
		}
		v, e := tx.ServiceCandidate(card.ID, "", now)
		if e != nil {
			return e
		}
		if v.Fingerprint != candidate.Fingerprint || v.EndpointRevision != want.Revision {
			t.Fatal("candidate changed after rekey")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	assertNoPlain()
}

func TestServiceCandidatePolicyWriteAtomic(t *testing.T) {
	db := newStore(t)
	var first, second, third string
	if e := db.PutSetting(t.Context(), "ssh.deny_cidrs", []byte(`[]`)); e != nil {
		t.Fatal(e)
	}
	read := func() string {
		t.Helper()
		var revision string
		if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error { var e error; revision, e = tx.CandidatePolicyRevision(); return e }); e != nil {
			t.Fatal(e)
		}
		return revision
	}
	first = read()
	if e := db.PutSetting(t.Context(), "ssh.deny_cidrs", []byte("invalid JSON")); e == nil || read() != first {
		t.Fatal("malformed policy changed generation")
	}
	if e := db.AuthTransaction(t.Context(), func(tx *AuthTx) error { return tx.SetSettingJSON("ssh.deny_cidrs", []byte(`["192.0.2.0/24"]`)) }); e != nil {
		t.Fatal(e)
	}
	second = read()
	if e := db.PutSetting(t.Context(), "ssh.deny_cidrs", []byte(`[]`)); e != nil {
		t.Fatal(e)
	}
	third = read()
	if first == "" || first == second || second == third || first == third {
		t.Fatal("policy revision reused")
	}
	if _, e := db.main.Exec("CREATE TRIGGER refusal BEFORE UPDATE ON meta WHEN NEW.key='inventory.candidate-policy-revision' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END"); e != nil {
		t.Fatal(e)
	}
	if e := db.PutSetting(t.Context(), "ssh.deny_cidrs", []byte(`["127.0.0.0/8"]`)); e == nil {
		t.Fatal("policy change outlived revision refusal")
	}
	value, ok, e := db.GetSetting(t.Context(), "ssh.deny_cidrs")
	if e != nil || !ok || string(value) != "[]" || read() != third {
		t.Fatal("policy changed after rollback")
	}
	if _, e = db.main.Exec("DROP TRIGGER refusal;UPDATE meta SET value='invalid' WHERE key='inventory.candidate-policy-revision'"); e != nil {
		t.Fatal(e)
	}
	if e = db.AuthTransaction(t.Context(), func(tx *AuthTx) error { _, e := tx.CandidatePolicyRevision(); return e }); !errors.Is(e, ErrInventoryConflict) {
		t.Fatal("malformed generation accepted", e)
	}
	if _, e = db.main.Exec("UPDATE meta SET value='' WHERE key='inventory.candidate-policy-revision'"); e != nil {
		t.Fatal(e)
	}
	if e = db.AuthTransaction(t.Context(), func(tx *AuthTx) error { _, e := tx.CandidatePolicyRevision(); return e }); !errors.Is(e, ErrInventoryConflict) {
		t.Fatal("empty persisted generation accepted", e)
	}
}
