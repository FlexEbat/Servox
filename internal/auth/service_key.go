package auth

import (
	"servox/internal/store"
	"servox/internal/validate"
)

func serviceKeyOp(op string) bool {
	return candidateKeyOp(op) || op == "servers.service-key.get" || op == "servers.service-key.issue" || op == "servers.service-key.discard"
}

func (s *Service) serviceKey(t *store.AuthTx, a access, op string, in Input) (Result, error) {
	var out Result
	if candidateKeyOp(op) {
		return s.serviceCandidate(t, a, op, in)
	}
	if !serviceKeyOp(op) {
		return out, store.ErrInventoryNotFound
	}
	id, ok := validate.ParseID(in.ID)
	if !ok {
		return out, store.ErrInventoryNotFound
	}
	if op == "servers.service-key.get" {
		v, e := t.ServiceKeyDraft(id)
		if e == nil {
			v, e = s.serviceKeyProofView(t, id, v)
		}
		out.Data = v
		return out, e
	}
	expectedCount := 2
	if op == "servers.service-key.discard" {
		expectedCount = 3
	}
	if len(in.Identity) != expectedCount {
		return out, validation("invalid_json", "")
	}
	revision, ok := field(in.Identity, "endpoint_revision", "")
	if !ok || !validate.EndpointRevision(revision) {
		return out, validation("invalid_json", "endpoint_revision")
	}
	name, ok := field(in.Identity, "confirm_name", "")
	if !ok || name == "" {
		return out, store.ErrInventoryConfirmation
	}
	var v store.ServiceKeyDraft
	var e error
	if op == "servers.service-key.issue" {
		v, e = t.IssueServiceKeyDraft(id, revision, name, s.key, a.now)
	} else {
		fp, ok := field(in.Identity, "expected_fingerprint", "")
		if !ok || !validate.HostFingerprint(fp) {
			return out, validation("fingerprint_invalid", "expected_fingerprint")
		}
		v, e = t.DiscardServiceKeyDraft(id, revision, name, fp, a.now)
	}
	if e == nil {
		v, e = s.serviceKeyProofView(t, id, v)
	}
	out.Data = v
	out.inventoryTarget = id
	return out, e
}
