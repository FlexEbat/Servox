import { expect, it } from "vitest";
import { APIError } from "../../lib/api";
import type { Server } from "./model";
import type { ServiceDraft } from "./service-key-data";
import {
  candidateDraft,
  candidateFault,
  candidateBound,
  candidateAllowed,
  candidateMutation,
  candidatePromotionFresh,
  matchesCandidateMutation,
  type CandidateAction,
  type CandidateDraft,
} from "./candidate-data";

const revision = "a".repeat(64),
  next = "b".repeat(64),
  existing = "SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA",
  newFingerprint = "SHA256:oIVTIburEfZKUwOmv9YkLGMk4rLhYLrW27NcxmLbxTU",
  currentCreated = "2026-02-01T10:00:00.123456789Z",
  candidateCreated = "2026-03-01T10:00:00.123456789Z",
  currentPublic =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f",
  candidatePublic =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB8eHRwbGhkYFxYVFBMSERAPDg0MCwoJCAcGBQQDAgEA",
  verified = {
    outcome: "verified" as const,
    checked_at: "2026-03-01T10:00:01.123456789Z",
  },
  unconfirmed = { ...verified, outcome: "unconfirmed" as const },
  current: ServiceDraft = {
    state: "local_only",
    public_key: currentPublic,
    fingerprint: existing,
    created_at: currentCreated,
    endpoint_revision: revision,
    proof_available: true,
    last_proof: null,
  },
  absent: CandidateDraft = {
    state: "absent",
    public_key: "",
    fingerprint: "",
    created_at: "",
    endpoint_revision: revision,
    current_fingerprint: existing,
    current_created_at: currentCreated,
    proof_available: false,
    promote_available: false,
    last_proof: null,
  },
  present: CandidateDraft = {
    ...absent,
    state: "local_only",
    public_key: candidatePublic,
    fingerprint: newFingerprint,
    created_at: candidateCreated,
    proof_available: true,
  },
  eligible: CandidateDraft = {
    ...present,
    promote_available: true,
    last_proof: verified,
  };
const card: Server = {
  id: "41",
  name: "Sample",
  host: "127.0.0.1",
  port: 2207,
  group_id: null,
  country: "",
  description: "",
  tags: [],
  status: "unknown",
  maintenance_until: null,
  inventory_only: true,
  endpoint_revision: revision,
  host_key: {
    fingerprint: "SHA256:" + "A".repeat(43),
    key_type: "ssh-ed25519",
    pinned_at: currentCreated,
  },
};

it("accepts only closed candidate DTOs with validated public key and exact timestamps", async () => {
  for (const x of [
    absent,
    present,
    eligible,
    { ...present, proof_available: false },
    { ...present, last_proof: unconfirmed },
  ])
    expect(await candidateDraft(x)).toEqual(x);
  for (const x of [
    undefined,
    null,
    [],
    5,
    {},
    { ...absent, unknown: "raw" },
    { ...absent, current_fingerprint: "bad" },
    { ...absent, current_created_at: "2026-02-01T10:00:00Z" },
    { ...absent, current_created_at: "2026-02-29T10:00:00.123456789Z" },
    { ...absent, promote_available: "true" },
    { ...absent, promote_available: true },
    { ...present, created_at: "2026-03-01T10:00:00Z" },
    { ...present, fingerprint: existing, public_key: currentPublic },
    { ...present, fingerprint: existing },
    { ...present, public_key: candidatePublic + " comment" },
    { ...present, promote_available: true, last_proof: unconfirmed },
    { ...eligible, proof_available: false },
    { ...present, last_proof: { ...verified, raw: "secret" } },
    { ...present, proof_available: undefined },
    { ...present, endpoint_revision: "bad" },
  ])
    expect(await candidateDraft(x)).toBeNull();
});

it("requires a fresh matching current draft and the explicitly confirmed exact name and digests for every action", () => {
  expect(candidateBound(absent, current, revision)).toBe(true);
  for (const x of [
    null,
    { ...current, state: "absent" as const },
    { ...current, endpoint_revision: next },
    { ...current, fingerprint: newFingerprint },
    { ...current, created_at: candidateCreated },
  ])
    expect(candidateBound(absent, x, revision)).toBe(false);
  expect(candidateBound(null, current, revision)).toBe(false);
  expect(candidateBound(absent, current, next)).toBe(false);
  const base = {
    endpoint_revision: revision,
    confirm_name: "Sample",
    current_fingerprint: existing,
  };
  const proposed = { ...base, candidate_fingerprint: newFingerprint };
  expect(
    candidateMutation(
      "issue",
      absent,
      current,
      "Sample",
      "Sample",
      existing,
      "",
    ),
  ).toEqual(base);
  for (const kind of ["discard", "verify", "promote"] as const)
    expect(
      candidateMutation(
        kind,
        eligible,
        current,
        "Sample",
        "Sample",
        existing,
        newFingerprint,
      ),
    ).toEqual(proposed);
  for (const x of [
    candidateMutation(
      "issue",
      present,
      current,
      "Sample",
      "Sample",
      existing,
      "",
    ),
    candidateMutation(
      "issue",
      absent,
      current,
      "Sample",
      "Sample",
      existing,
      newFingerprint,
    ),
    candidateMutation(
      "issue",
      absent,
      current,
      "Sample",
      "Sample ",
      existing,
      "",
    ),
    candidateMutation("issue", absent, current, "", "", "", ""),
    candidateMutation(
      "issue",
      absent,
      current,
      "Sample",
      "Sample",
      newFingerprint,
      "",
    ),
    candidateMutation(
      "discard",
      present,
      current,
      "Sample",
      "Sample",
      existing,
      newFingerprint.slice(1),
    ),
    candidateMutation(
      "discard",
      null,
      current,
      "Sample",
      "Sample",
      existing,
      newFingerprint,
    ),
    candidateMutation(
      "discard",
      absent,
      current,
      "Sample",
      "Sample",
      existing,
      newFingerprint,
    ),
    candidateMutation(
      "verify",
      { ...present, proof_available: false },
      current,
      "Sample",
      "Sample",
      existing,
      newFingerprint,
    ),
    candidateMutation(
      "promote",
      present,
      current,
      "Sample",
      "Sample",
      existing,
      newFingerprint,
    ),
    candidateMutation("issue", absent, null, "Sample", "Sample", existing, ""),
  ])
    expect(x).toBeNull();
  expect(candidateAllowed("issue", absent, "unknown")).toBe(true);
  expect(candidateAllowed("verify", present, "offline")).toBe(true);
  expect(candidateAllowed("promote", eligible, "unknown")).toBe(true);
  expect(candidateAllowed("discard", present, "host_key_mismatch")).toBe(true);
  for (const action of ["issue", "verify", "promote"] as const)
    expect(
      candidateAllowed(
        action,
        action === "issue" ? absent : eligible,
        "host_key_mismatch",
      ),
    ).toBe(false);
  expect(candidateAllowed("discard", absent, "unknown")).toBe(false);
  expect(candidateAllowed("issue", null, "unknown")).toBe(false);
});

it("correlates exact fresh card/current/candidate projections for each committed local mutation", () => {
  const after = { ...card, endpoint_revision: next };
  const stillCurrent = { ...current, endpoint_revision: next };
  const staged = { ...present, endpoint_revision: next };
  const gone = { ...absent, endpoint_revision: next };
  const proved = { ...staged, last_proof: verified, promote_available: true };
  const newCurrent: ServiceDraft = {
    ...stillCurrent,
    public_key: candidatePublic,
    fingerprint: newFingerprint,
    created_at: candidateCreated,
  };
  const promoted = {
    ...gone,
    current_fingerprint: newFingerprint,
    current_created_at: candidateCreated,
  };
  const check = (
    action: CandidateAction,
    before: CandidateDraft,
    result: CandidateDraft,
    read: CandidateDraft,
    live: ServiceDraft,
    newCard: Server = after,
    oldCard: Server = card,
    oldCurrent: ServiceDraft = current,
  ) =>
    matchesCandidateMutation(
      action,
      oldCard,
      newCard,
      oldCurrent,
      before,
      result,
      live,
      read,
    );
  expect(check("issue", absent, staged, staged, stillCurrent)).toBe(true);
  expect(check("discard", present, gone, gone, stillCurrent)).toBe(true);
  expect(
    check(
      "discard",
      present,
      gone,
      gone,
      stillCurrent,
      { ...after, status: "host_key_mismatch" },
      { ...card, status: "host_key_mismatch" },
    ),
  ).toBe(true);
  expect(
    check(
      "verify",
      present,
      proved,
      { ...proved, promote_available: false },
      stillCurrent,
    ),
  ).toBe(true);
  expect(
    check(
      "verify",
      present,
      { ...staged, last_proof: unconfirmed },
      { ...staged, last_proof: unconfirmed },
      stillCurrent,
    ),
  ).toBe(true);
  expect(check("promote", eligible, promoted, promoted, newCurrent)).toBe(true);
  expect(
    check("promote", eligible, promoted, promoted, {
      ...newCurrent,
      last_proof: verified,
    }),
  ).toBe(false);
  for (const v of [
    { ...after, id: "42" },
    { ...after, name: "Other" },
    { ...after, host: "127.0.0.2" },
    { ...after, port: 22 },
    { ...after, inventory_only: false },
    { ...after, status: "host_key_mismatch" as const },
    { ...after, endpoint_revision: revision },
    { ...after, endpoint_revision: "bad" },
    { ...after, host_key: undefined },
    {
      ...after,
      host_key: {
        ...card.host_key!,
        fingerprint: "SHA256:" + "B".repeat(42) + "A",
      },
    },
    { ...after, host_key: { ...card.host_key!, key_type: "ssh-rsa" } },
    { ...after, host_key: { ...card.host_key!, pinned_at: candidateCreated } },
  ])
    expect(check("verify", present, proved, proved, stillCurrent, v)).toBe(
      false,
    );
  for (const read of [
    { ...proved, endpoint_revision: revision },
    { ...proved, current_fingerprint: newFingerprint },
    { ...proved, public_key: currentPublic },
    { ...proved, fingerprint: existing },
    { ...proved, created_at: currentCreated },
    { ...proved, last_proof: null },
    { ...proved, last_proof: unconfirmed },
    { ...proved, last_proof: { ...verified, checked_at: candidateCreated } },
    { ...proved, state: "absent" as const },
  ])
    expect(check("verify", present, proved, read, stillCurrent)).toBe(false);
  for (const wrong of [
    { ...stillCurrent, endpoint_revision: revision },
    { ...stillCurrent, public_key: candidatePublic },
    { ...stillCurrent, created_at: candidateCreated },
    { ...stillCurrent, fingerprint: newFingerprint },
  ])
    expect(check("verify", present, proved, proved, wrong)).toBe(false);
  expect(check("issue", absent, proved, proved, stillCurrent)).toBe(false);
  expect(check("issue", present, staged, staged, stillCurrent)).toBe(false);
  expect(check("discard", present, staged, staged, stillCurrent)).toBe(false);
  expect(check("verify", present, staged, staged, stillCurrent)).toBe(false);
  expect(
    check(
      "verify",
      present,
      { ...proved, public_key: currentPublic },
      { ...proved, public_key: currentPublic },
      stillCurrent,
    ),
  ).toBe(false);
  expect(check("promote", present, promoted, promoted, newCurrent)).toBe(false);
  expect(check("promote", eligible, gone, gone, stillCurrent)).toBe(false);
  expect(
    check("promote", eligible, promoted, promoted, {
      ...newCurrent,
      public_key: currentPublic,
    }),
  ).toBe(false);
  expect(
    check("verify", present, proved, proved, stillCurrent, after, {
      ...card,
      host_key: undefined,
    }),
  ).toBe(false);
  expect(
    check("verify", present, proved, proved, stillCurrent, after, {
      ...card,
      inventory_only: false,
    }),
  ).toBe(false);
  expect(
    check("verify", present, proved, proved, stillCurrent, after, card, {
      ...current,
      endpoint_revision: next,
    }),
  ).toBe(false);
});

it("only classifies exact correlated API refusals and otherwise requires reconciliation", () => {
  const err = (status: number, code: string, wire = true) =>
    new APIError(
      status,
      { error: { code, field: "PRIVATE" }, request_id: "PRIVATE" },
      wire,
    );
  expect(candidateFault(err(409, "conflict_state"))).toBe("candidateStale");
  expect(candidateFault(err(403, "step_up_required"))).toBe("keyStep");
  expect(candidateFault(err(409, "host_key_mismatch"))).toBe(
    "serviceProofMismatch",
  );
  expect(candidateFault(err(403, "outbound_denied"))).toBe("keyPolicyDenied");
  expect(candidateFault(err(429, "rate_limited"))).toBe("keyLimit");
  expect(candidateFault(err(500, "internal"))).toBe("candidateUncertain");
  expect(candidateFault(err(403, "step_up_required", false))).toBe(
    "candidateUncertain",
  );
  expect(candidateFault(Error("PRIVATE"))).toBe("candidateUncertain");
});

it("never offers promotion after the browser-observed proof window", () => {
  const at = Date.parse(verified.checked_at);
  expect(candidatePromotionFresh(eligible, at)).toBe(true);
  expect(candidatePromotionFresh(eligible, at + 299999)).toBe(true);
  expect(candidatePromotionFresh(eligible, at + 300000)).toBe(false);
  expect(candidatePromotionFresh(eligible, at - 1)).toBe(false);
  expect(candidatePromotionFresh(eligible, NaN)).toBe(false);
  expect(candidatePromotionFresh(null, at)).toBe(false);
  expect(candidatePromotionFresh(present, at)).toBe(false);
  expect(candidatePromotionFresh({ ...eligible, last_proof: null }, at)).toBe(
    false,
  );
  expect(
    candidatePromotionFresh({ ...eligible, last_proof: unconfirmed }, at),
  ).toBe(false);
});
