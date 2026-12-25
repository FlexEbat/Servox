package auth

import (
	"strconv"
	"strings"

	"servox/internal/store"
	"servox/internal/validate"
)

const candidateProofOp = "servers.service-key.candidate_verify"

func candidateKeyOp(op string) bool {
	switch op {
	case "servers.service-key.candidate_get", "servers.service-key.candidate_issue", "servers.service-key.candidate_discard", "servers.service-key.candidate_promote":
		return true
	default:
		return false
	}
}
func candidateInput(in Input, existing bool) (store.CandidateExpectation, error) {
	var want store.CandidateExpectation
	count := 3
	if existing {
		count = 4
	}
	revision, ok := field(in.Identity, "endpoint_revision", "")
	if len(in.Identity) != count || !ok || !validate.EndpointRevision(revision) {
		return want, validation("invalid_json", "endpoint_revision")
	}
	name, ok := field(in.Identity, "confirm_name", "")
	if !ok || name == "" {
		return want, store.ErrInventoryConfirmation
	}
	current, ok := field(in.Identity, "current_fingerprint", "")
	if !ok || !validate.HostFingerprint(current) {
		return want, validation("fingerprint_invalid", "current_fingerprint")
	}
	want = store.CandidateExpectation{Revision: revision, Name: name, CurrentFingerprint: current}
	if existing {
		fp, ok := field(in.Identity, "candidate_fingerprint", "")
		if !ok || !validate.HostFingerprint(fp) {
			return want, validation("fingerprint_invalid", "candidate_fingerprint")
		}
		want.CandidateFingerprint = fp
	}
	return want, nil
}

// The proof's scope includes current startup policy generation, fixed remote
// account, authenticated panel account/session and exact configured deny policy.
// A restart or changed effective policy requires a new explicit verification.
func (s *Service) candidateScope(t *store.AuthTx, a access, id int64, revision string, expected *inspectionEndpoint) (inspectionEndpoint, store.HostKeyTarget, string, error) {
	target, row, _, e := s.inspectionTargetRecord(t, id, revision, expected)
	if e != nil {
		return target, row, "", e
	}
	proof, ok := s.hostKeys.(serviceProofInspector)
	if !ok || target.Name != "" || !proof.ServiceProofAllowed(target.Address) || !validate.ServiceProofUser(proof.ServiceProofAccount()) {
		return target, row, "", deny(403, "outbound_denied")
	}
	if row.Status == "host_key_mismatch" {
		return target, row, "", deny(409, "host_key_mismatch")
	}
	denies, e := t.Setting("ssh.deny_cidrs")
	if e != nil {
		return target, row, "", e
	}
	policyRevision, e := t.CandidatePolicyRevision()
	if e != nil {
		return target, row, "", e
	}
	scope := digest(strings.Join([]string{s.candidateGeneration, target.Address.String(), proof.ServiceProofAccount(), strconv.FormatInt(a.u.ID, 10), a.s.ID, digest(denies), policyRevision}, "\n"))
	return target, row, scope, nil
}
func (s *Service) candidateView(t *store.AuthTx, a access, id int64) (store.ServiceCandidate, error) {
	v, e := t.ServiceCandidate(id, "", a.now)
	if e != nil || v.State != "local_only" {
		return v, e
	}
	_, _, scope, e := s.candidateScope(t, a, id, v.EndpointRevision, nil)
	if e != nil {
		return v, nil
	} // No proof availability when the policy or target cannot be checked.
	return t.ServiceCandidate(id, scope, a.now)
}
func (s *Service) serviceCandidate(t *store.AuthTx, a access, op string, in Input) (Result, error) {
	var out Result
	id, ok := validate.ParseID(in.ID)
	if !ok {
		return out, store.ErrInventoryNotFound
	}
	if op == "servers.service-key.candidate_get" {
		v, e := s.candidateView(t, a, id)
		out.Data = v
		return out, e
	}
	want, e := candidateInput(in, op != "servers.service-key.candidate_issue")
	if e != nil {
		return out, e
	}
	switch op {
	case "servers.service-key.candidate_issue":
		e = t.IssueServiceCandidate(id, want, s.key, a.now)
	case "servers.service-key.candidate_discard":
		e = t.DiscardServiceCandidate(id, want, a.now)
	case "servers.service-key.candidate_promote":
		_, _, scope, err := s.candidateScope(t, a, id, want.Revision, nil)
		if err != nil {
			return out, err
		}
		e = t.PromoteServiceCandidate(id, want, scope, s.key, a.now)
	default:
		return out, store.ErrInventoryNotFound
	}
	if e != nil {
		return out, e
	}
	v, e := s.candidateView(t, a, id)
	out.Data = v
	out.inventoryTarget = id
	return out, e
}
