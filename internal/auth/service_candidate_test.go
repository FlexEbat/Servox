package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"servox/internal/secrets"
	"servox/internal/sshx"
	"servox/internal/store"
	"strconv"
	"testing"
	"time"
)

func TestServiceCandidateAuthorizationTransitions(t *testing.T) {
	for _, mode := range []string{"verified", "unconfirmed", "missing signature", "policy changed before sign", "policy changed after sign", "scope changed before sign", "revoked before sign", "revision changed after sign", "mismatch", "transport", "limited", "busy", "audit write refusal", "proof write refusal", "final projection refusal", "clear proof refusal", "promote audit refusal", "scope changed before promote", "scope reverted before promote", "denied before promote", "restart before promote", "expired proof"} {
		t.Run(mode, func(t *testing.T) {
			l := fixture(t)
			u, session := elevated(l)
			card, _ := pinnedTrustFixture(l, "127.0.0.1")
			addr := netip.MustParseAddrPort("127.0.0.1:12222")
			fake := &syntheticServiceProof{syntheticInspection: syntheticInspection{target: addr}, enabled: true, account: "fixture"}
			l.hostKeys = fake
			var draft store.ServiceKeyDraft
			l.tx(func(tx *store.AuthTx) error {
				d, e := tx.InventoryDetail(card.ID)
				if e != nil {
					return e
				}
				draft, e = tx.IssueServiceKeyDraft(card.ID, d.EndpointRevision, card.Name, l.key, l.now())
				return e
			})
			input := func(v store.ServiceCandidate, include bool) Input {
				m := map[string]any{"endpoint_revision": v.EndpointRevision, "confirm_name": card.Name, "current_fingerprint": v.CurrentFingerprint}
				if include {
					m["candidate_fingerprint"] = v.Fingerprint
				}
				in := attrs(m)
				in.ID = strconv.FormatInt(card.ID, 10)
				return in
			}
			candidate := l.do(session, "servers.service-key.candidate_issue", input(store.ServiceCandidate{EndpointRevision: draft.EndpointRevision, CurrentFingerprint: draft.Fingerprint}, false)).Data.(store.ServiceCandidate)
			if !candidate.ProofAvailable || candidate.PromoteAvailable {
				t.Fatal("wrong preflight view")
			}
			if mode == "clear proof refusal" {
				if e := l.fault("candidate-clear"); e != nil {
					t.Fatal(e)
				}
			}
			setDeny := func(value string) {
				l.tx(func(tx *store.AuthTx) error { return tx.SetSettingJSON("ssh.deny_cidrs", json.RawMessage(value)) })
			}
			fake.runProof = func(c context.Context, before func(context.Context) error, use func(context.Context, func(secrets.Secret) error) error) error {
				if e := before(c); e != nil {
					return e
				}
				switch mode {
				case "policy changed before sign":
					setDeny(`["127.0.0.0/8"]`)
				case "scope changed before sign":
					setDeny(`["192.0.2.0/24"]`)
				case "revoked before sign":
					l.tx(func(tx *store.AuthTx) error { _, e := tx.DeleteSession(digest(session), u.ID); return e })
				case "mismatch":
					return sshx.ErrPinnedKeyMismatch
				case "transport":
					return errors.New("synthetic peer diagnostic")
				case "limited":
					return sshx.ErrAccessLimited
				case "busy":
					return sshx.ErrHostKeyBusy
				case "unconfirmed":
					return sshx.ErrAccessRejected
				case "missing signature":
					return nil
				}
				if e := use(c, func(seed secrets.Secret) error {
					if len(seed.Reveal()) != 32 {
						t.Fatal("wrong scoped seed")
					}
					return nil
				}); e != nil {
					return e
				}
				switch mode {
				case "policy changed after sign":
					setDeny(`["127.0.0.0/8"]`)
				case "revision changed after sign":
					l.tx(func(tx *store.AuthTx) error { _, e := tx.SetInventoryMaintenance(card.ID, "", l.now()); return e })
				case "audit write refusal":
					if e := l.fault("audit-write"); e != nil {
						t.Fatal(e)
					}
				case "final projection refusal":
					if e := l.fault("candidate-final-projection"); e != nil {
						t.Fatal(e)
					}
				case "proof write refusal":
					if e := l.fault("candidate-proof-write"); e != nil {
						t.Fatal(e)
					}
				}
				return nil
			}
			ctx := AuditContext(t.Context(), "server.service_key_candidate_verify", "", "192.0.2.1")
			res, e := l.VerifyServiceCandidateProof(ctx, session, func() (Input, error) { return input(candidate, true), nil })
			switch mode {
			case "policy changed before sign", "policy changed after sign":
				wantCode(t, e, "outbound_denied")
			case "scope changed before sign", "revision changed after sign":
				wantCode(t, e, "conflict_state")
			case "revoked before sign":
				wantCode(t, e, "unauthenticated")
			case "mismatch":
				wantCode(t, e, "host_key_mismatch")
			case "transport":
				wantCode(t, e, "hostkey_check_failed")
			case "limited", "busy":
				wantCode(t, e, "rate_limited")
			case "final projection refusal":
				wantCode(t, e, "conflict_state")
			case "audit write refusal", "proof write refusal", "clear proof refusal":
				if e == nil || MapError(e).Status != 500 {
					t.Fatal("fault escaped", e)
				}
			default:
				if e != nil {
					t.Fatal(e)
				}
				candidate = res.Data.(store.ServiceCandidate)
				if candidate.LastProof == nil {
					t.Fatal("proof history missing")
				}
				if mode == "unconfirmed" || mode == "missing signature" {
					if candidate.PromoteAvailable || candidate.LastProof.Outcome != "unconfirmed" {
						t.Fatal("uncertainty promoted")
					}
				} else if !candidate.PromoteAvailable || candidate.LastProof.Outcome != "verified" {
					t.Fatal("verified promotion unavailable")
				}
			}
			if e == nil {
				switch mode {
				case "verified":
					v := l.do(session, "servers.service-key.candidate_promote", input(candidate, true)).Data.(store.ServiceCandidate)
					if v.State != "absent" || v.CurrentFingerprint != candidate.Fingerprint {
						t.Fatal("wrong promotion")
					}
					return
				case "promote audit refusal":
					if e = l.fault("audit-write"); e != nil {
						t.Fatal(e)
					}
					_, e = l.Protected(AuditContext(t.Context(), "server.service_key_candidate_promote", "", "192.0.2.1"), session, "servers.service-key.candidate_promote", func() (Input, error) { return input(candidate, true), nil })
					if e == nil || MapError(e).Status != 500 {
						t.Fatal("promotion audit failure ignored", e)
					}
				case "scope changed before promote":
					setDeny(`["192.0.2.0/24"]`)
					l.denied(session, "servers.service-key.candidate_promote", input(candidate, true), "conflict_state")
				case "scope reverted before promote":
					var initial string
					l.tx(func(tx *store.AuthTx) error { var e error; initial, e = tx.Setting("ssh.deny_cidrs"); return e })
					setDeny(`["192.0.2.0/24"]`)
					setDeny(initial)
					l.denied(session, "servers.service-key.candidate_promote", input(candidate, true), "conflict_state")
				case "denied before promote":
					setDeny(`["127.0.0.0/8"]`)
					l.denied(session, "servers.service-key.candidate_promote", input(candidate, true), "outbound_denied")
				case "restart before promote":
					l.candidateGeneration = token()
					l.denied(session, "servers.service-key.candidate_promote", input(candidate, true), "conflict_state")
				case "expired proof":
					l.clock.Advance(6 * time.Minute)
					l.denied(session, "servers.service-key.candidate_promote", input(candidate, true), "step_up_required")
				default:
					l.denied(session, "servers.service-key.candidate_promote", input(candidate, true), "conflict_state")
				}
			}
			l.tx(func(tx *store.AuthTx) error {
				d, e := tx.ServiceKeyDraft(card.ID)
				if e != nil {
					return e
				}
				if d.Fingerprint != draft.Fingerprint {
					t.Fatal("current lost on failure")
				}
				return nil
			})
		})
	}
}

func TestServiceCandidateInputAndScopeRefusals(t *testing.T) {
	l := fixture(t)
	u, session := elevated(l)
	card, _ := pinnedTrustFixture(l, "127.0.0.1")
	addr := netip.MustParseAddrPort("127.0.0.1:12222")
	fake := &syntheticServiceProof{syntheticInspection: syntheticInspection{target: addr}, enabled: true, account: "fixture"}
	l.hostKeys = fake
	var draft store.ServiceKeyDraft
	l.tx(func(tx *store.AuthTx) error {
		d, e := tx.InventoryDetail(card.ID)
		if e != nil {
			return e
		}
		draft, e = tx.IssueServiceKeyDraft(card.ID, d.EndpointRevision, card.Name, l.key, l.now())
		return e
	})
	makeInput := func(values map[string]any) Input {
		in := attrs(values)
		in.ID = strconv.FormatInt(card.ID, 10)
		return in
	}
	for _, row := range []struct {
		op, code string
		v        map[string]any
	}{
		{"servers.service-key.candidate_issue", "confirmation_required", map[string]any{"endpoint_revision": draft.EndpointRevision, "confirm_name": nil, "current_fingerprint": draft.Fingerprint}},
		{"servers.service-key.candidate_issue", "fingerprint_invalid", map[string]any{"endpoint_revision": draft.EndpointRevision, "confirm_name": card.Name, "current_fingerprint": 123}},
		{"servers.service-key.candidate_discard", "fingerprint_invalid", map[string]any{"endpoint_revision": draft.EndpointRevision, "confirm_name": card.Name, "current_fingerprint": draft.Fingerprint, "candidate_fingerprint": nil}},
	} {
		l.denied(session, row.op, makeInput(row.v), row.code)
	}
	l.denied(session, "servers.service-key.candidate_get", Input{ID: "bad"}, "not_found")
	v := l.do(session, "servers.service-key.candidate_issue", makeInput(map[string]any{"endpoint_revision": draft.EndpointRevision, "confirm_name": card.Name, "current_fingerprint": draft.Fingerprint})).Data.(store.ServiceCandidate)
	id := Input{ID: strconv.FormatInt(card.ID, 10)}
	verify := func() (Input, error) {
		return makeInput(map[string]any{"endpoint_revision": v.EndpointRevision, "confirm_name": card.Name, "current_fingerprint": v.CurrentFingerprint, "candidate_fingerprint": v.Fingerprint}), nil
	}
	_, e := l.VerifyServiceCandidateProof(l.t.Context(), session, func() (Input, error) { return Input{ID: id.ID}, nil })
	wantCode(t, e, "invalid_json")
	fake.enabled = false
	if l.do(session, "servers.service-key.candidate_get", id).Data.(store.ServiceCandidate).ProofAvailable {
		t.Fatal("disabled policy available")
	}
	_, e = l.VerifyServiceCandidateProof(l.t.Context(), session, verify)
	wantCode(t, e, "outbound_denied")
	fake.enabled = true
	l.tx(func(tx *store.AuthTx) error { _, e := tx.FlagHostKeyMismatch(card.ID, v.EndpointRevision); return e })
	_, e = l.VerifyServiceCandidateProof(l.t.Context(), session, verify)
	wantCode(t, e, "host_key_mismatch")
	if fake.calls != 0 {
		t.Fatal("denied call reached fixture")
	}
	l.tx(func(tx *store.AuthTx) error {
		a := access{u: u, now: l.now()}
		in, _ := verify()
		_, e := l.serviceCandidate(tx, a, "unknown", in)
		if !errors.Is(e, store.ErrInventoryNotFound) {
			t.Fatal(e)
		}
		return nil
	})
}

func TestServiceCandidateNewAttemptRetiresPromotionAuthority(t *testing.T) {
	l := fixture(t)
	_, session := elevated(l)
	card, _ := pinnedTrustFixture(l, "127.0.0.1")
	addr := netip.MustParseAddrPort("127.0.0.1:12222")
	peer := &syntheticServiceProof{syntheticInspection: syntheticInspection{target: addr}, enabled: true, account: "fixture"}
	l.hostKeys = peer
	var current store.ServiceKeyDraft
	l.tx(func(tx *store.AuthTx) error {
		d, e := tx.InventoryDetail(card.ID)
		if e != nil {
			return e
		}
		current, e = tx.IssueServiceKeyDraft(card.ID, d.EndpointRevision, card.Name, l.key, l.now())
		return e
	})
	makeInput := func(v store.ServiceCandidate, include bool) Input {
		m := map[string]any{"endpoint_revision": v.EndpointRevision, "confirm_name": card.Name, "current_fingerprint": v.CurrentFingerprint}
		if include {
			m["candidate_fingerprint"] = v.Fingerprint
		}
		in := attrs(m)
		in.ID = strconv.FormatInt(card.ID, 10)
		return in
	}
	v := l.do(session, "servers.service-key.candidate_issue", makeInput(store.ServiceCandidate{CurrentFingerprint: current.Fingerprint, EndpointRevision: current.EndpointRevision}, false)).Data.(store.ServiceCandidate)
	peer.runProof = func(c context.Context, before func(context.Context) error, use func(context.Context, func(secrets.Secret) error) error) error {
		if e := before(c); e != nil {
			return e
		}
		return use(c, func(secrets.Secret) error { return nil })
	}
	input := func() (Input, error) { return makeInput(v, true), nil }
	res, e := l.VerifyServiceCandidateProof(t.Context(), session, input)
	if e != nil {
		t.Fatal(e)
	}
	v = res.Data.(store.ServiceCandidate)
	if !v.PromoteAvailable {
		t.Fatal("verified candidate unavailable")
	}
	peer.runProof = func(c context.Context, before func(context.Context) error, _ func(context.Context, func(secrets.Secret) error) error) error {
		// The intent is committed, no DB writer is held across this callback, and
		// a concurrent explicit promotion cannot consume the old successful proof.
		l.denied(session, "servers.service-key.candidate_promote", makeInput(v, true), "conflict_state")
		if e := before(c); e != nil {
			return e
		}
		return sshx.ErrAccessLimited
	}
	_, e = l.VerifyServiceCandidateProof(t.Context(), session, input)
	wantCode(t, e, "rate_limited")
	after := l.do(session, "servers.service-key.candidate_get", Input{ID: strconv.FormatInt(card.ID, 10)}).Data.(store.ServiceCandidate)
	if after.PromoteAvailable || after.LastProof != nil || after.CurrentFingerprint != current.Fingerprint {
		t.Fatal("failed attempt resurrected prior proof")
	}
	l.denied(session, "servers.service-key.candidate_promote", makeInput(v, true), "conflict_state")
}

func TestServiceCandidateProofIntentCannotSurviveABA(t *testing.T) {
	for _, mode := range []string{"mismatch then matching pin", "newer verification intent", "mismatch before sign", "newer intent before sign"} {
		t.Run("BUG-63 "+mode, func(t *testing.T) {
			l := fixture(t)
			_, session := elevated(l)
			card, pin := pinnedTrustFixture(l, "127.0.0.1")
			peer := &syntheticServiceProof{syntheticInspection: syntheticInspection{target: netip.MustParseAddrPort("127.0.0.1:12222")}, enabled: true, account: "fixture"}
			l.hostKeys = peer
			var current store.ServiceKeyDraft
			l.tx(func(tx *store.AuthTx) error {
				d, e := tx.InventoryDetail(card.ID)
				if e != nil {
					return e
				}
				current, e = tx.IssueServiceKeyDraft(card.ID, d.EndpointRevision, card.Name, l.key, l.now())
				return e
			})
			makeInput := func(v store.ServiceCandidate, include bool) Input {
				m := map[string]any{"endpoint_revision": v.EndpointRevision, "confirm_name": card.Name, "current_fingerprint": v.CurrentFingerprint}
				if include {
					m["candidate_fingerprint"] = v.Fingerprint
				}
				in := attrs(m)
				in.ID = strconv.FormatInt(card.ID, 10)
				return in
			}
			candidate := l.do(session, "servers.service-key.candidate_issue", makeInput(store.ServiceCandidate{CurrentFingerprint: current.Fingerprint, EndpointRevision: current.EndpointRevision}, false)).Data.(store.ServiceCandidate)
			input := func() (Input, error) { return makeInput(candidate, true), nil }
			peer.runProof = func(c context.Context, before func(context.Context) error, use func(context.Context, func(secrets.Secret) error) error) error {
				if peer.calls > 1 {
					return sshx.ErrAccessLimited
				}
				if e := before(c); e != nil {
					return e
				}
				invalidate := func() {
					if mode == "mismatch then matching pin" || mode == "mismatch before sign" {
						l.tx(func(tx *store.AuthTx) error {
							_, e := tx.FlagHostKeyMismatch(card.ID, candidate.EndpointRevision)
							return e
						})
						l.tx(func(tx *store.AuthTx) error {
							_, e := tx.ObserveHostKey(card.ID, candidate.EndpointRevision, pin.Fingerprint, pin.KeyType)
							return e
						})
					} else {
						_, e := l.VerifyServiceCandidateProof(t.Context(), session, input)
						wantCode(t, e, "rate_limited")
					}
				}
				beforeSign := mode == "mismatch before sign" || mode == "newer intent before sign"
				if beforeSign {
					invalidate()
				}
				if e := use(c, func(secrets.Secret) error {
					if beforeSign {
						t.Fatal("retired attempt was allowed to sign")
					}
					return nil
				}); e != nil {
					return e
				}
				invalidate()
				return nil
			}
			res, e := l.VerifyServiceCandidateProof(t.Context(), session, input)
			wantCode(t, e, "conflict_state")
			if res.Data != nil {
				t.Fatal("stale attempt returned proof")
			}
			after := l.do(session, "servers.service-key.candidate_get", Input{ID: strconv.FormatInt(card.ID, 10)}).Data.(store.ServiceCandidate)
			if after.PromoteAvailable || after.LastProof != nil || after.CurrentFingerprint != current.Fingerprint {
				t.Fatal("invalidated attempt retained authority")
			}
			l.denied(session, "servers.service-key.candidate_promote", makeInput(after, true), "conflict_state")
			l.tx(func(tx *store.AuthTx) error {
				d, e := tx.ServiceKeyDraft(card.ID)
				if e != nil {
					return e
				}
				if d.Fingerprint != current.Fingerprint {
					t.Fatal("old local key lost")
				}
				return nil
			})
		})
	}
}
