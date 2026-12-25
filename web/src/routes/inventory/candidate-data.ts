import { APIError } from "../../lib/api";
import type { TextKey } from "../../i18n/ru";
import type { Server } from "./model";
import {
  endpointRevision,
  keyObservation,
  recordedFactsTime,
  storedHostKey,
} from "./detail-data";
import {
  serviceDraft,
  serviceFault,
  type ServiceDraft,
} from "./service-key-data";

export type CandidateAction = "issue" | "discard" | "verify" | "promote";
export type CandidateDraft = ServiceDraft & {
  current_fingerprint: string;
  current_created_at: string;
  promote_available: boolean;
};

const fields = [
  "state",
  "public_key",
  "fingerprint",
  "created_at",
  "endpoint_revision",
  "current_fingerprint",
  "current_created_at",
  "proof_available",
  "promote_available",
  "last_proof",
] as const;
function exactTime(raw: unknown) {
  const value = recordedFactsTime(raw);
  return value.length === 30 ? value : "";
}

// All metadata is public and closed. Reuse the current key's exact wire and
// WebCrypto fingerprint validation; a partially valid candidate is not usable.
export async function candidateDraft(
  raw: unknown,
): Promise<CandidateDraft | null> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw))
    return null;
  const x = raw as Record<string, unknown>;
  if (
    Object.keys(x).length !== fields.length ||
    !fields.every((k) => Object.hasOwn(x, k)) ||
    typeof x.promote_available !== "boolean"
  )
    return null;
  const current = keyObservation({
      key_type: "ssh-ed25519",
      fingerprint: x.current_fingerprint,
    }),
    current_created_at = exactTime(x.current_created_at);
  if (!current || !current_created_at) return null;
  const draft = await serviceDraft({
    state: x.state,
    public_key: x.public_key,
    fingerprint: x.fingerprint,
    created_at: x.created_at,
    endpoint_revision: x.endpoint_revision,
    proof_available: x.proof_available,
    last_proof: x.last_proof,
  });
  if (!draft) return null;
  if (
    draft.state === "local_only" &&
    (!exactTime(draft.created_at) || draft.fingerprint === current.fingerprint)
  )
    return null;
  if (
    x.promote_available &&
    !(
      draft.state === "local_only" &&
      draft.proof_available &&
      draft.last_proof?.outcome === "verified"
    )
  )
    return null;
  return {
    ...draft,
    current_fingerprint: current.fingerprint,
    current_created_at,
    promote_available: x.promote_available,
  };
}

export function candidateBound(
  candidate: CandidateDraft | null,
  current: ServiceDraft | null,
  shown: string,
): boolean {
  return (
    !!candidate &&
    current?.state === "local_only" &&
    !!endpointRevision(shown) &&
    candidate.endpoint_revision === shown &&
    current.endpoint_revision === shown &&
    candidate.current_fingerprint === current.fingerprint &&
    candidate.current_created_at === current.created_at
  );
}

export function candidateAllowed(
  action: CandidateAction,
  draft: CandidateDraft | null,
  status: Server["status"],
): boolean {
  if (!draft) return false;
  if (action === "discard")
    return (
      draft.state === "local_only" &&
      (status === "unknown" ||
        status === "offline" ||
        status === "host_key_mismatch")
    );
  if (status !== "unknown" && status !== "offline") return false;
  if (action === "issue") return draft.state === "absent";
  return (
    draft.state === "local_only" &&
    draft.proof_available &&
    (action === "verify" || draft.promote_available)
  );
}

// The server still authorizes each operation. Locally stop offering a
// previously allowed promotion after the five-minute proof window.
export function candidatePromotionFresh(
  draft: CandidateDraft | null,
  now: number,
): boolean {
  if (
    !draft?.promote_available ||
    draft.last_proof?.outcome !== "verified" ||
    !Number.isFinite(now)
  )
    return false;
  const age = now - Date.parse(draft.last_proof.checked_at);
  return age >= 0 && age < 300000;
}
export function candidateMutation(
  action: CandidateAction,
  draft: CandidateDraft | null,
  current: ServiceDraft | null,
  name: string,
  typedName: string,
  typedCurrent: string,
  typedCandidate: string,
) {
  if (
    !draft ||
    !candidateBound(draft, current, draft.endpoint_revision) ||
    !name ||
    typedName !== name ||
    typedCurrent !== draft.current_fingerprint
  )
    return null;
  const body = {
    endpoint_revision: draft.endpoint_revision,
    confirm_name: typedName,
    current_fingerprint: typedCurrent,
  };
  if (action === "issue")
    return draft.state === "absent" && typedCandidate === "" ? body : null;
  return candidateAllowed(action, draft, "unknown") &&
    typedCandidate === draft.fingerprint
    ? { ...body, candidate_fingerprint: typedCandidate }
    : null;
}

function sameKey(a: ServiceDraft, b: ServiceDraft) {
  return (
    a.state === b.state &&
    a.public_key === b.public_key &&
    a.fingerprint === b.fingerprint &&
    a.created_at === b.created_at
  );
}
function sameCandidate(a: CandidateDraft, b: CandidateDraft) {
  return (
    sameKey(a, b) &&
    a.current_fingerprint === b.current_fingerprint &&
    a.current_created_at === b.current_created_at &&
    a.last_proof?.outcome === b.last_proof?.outcome &&
    a.last_proof?.checked_at === b.last_proof?.checked_at
  );
}

// A committed response is insufficient on its own. Correlate three new reads,
// the same local card and pin, and both local public identities. Capability
// booleans may tighten during reads; only the last authoritative read governs.
export function matchesCandidateMutation(
  action: CandidateAction,
  before: Server,
  after: Server,
  oldCurrent: ServiceDraft,
  oldCandidate: CandidateDraft,
  reply: CandidateDraft,
  newCurrent: ServiceDraft,
  read: CandidateDraft,
): boolean {
  const prior = endpointRevision(before.endpoint_revision),
    revision = endpointRevision(after.endpoint_revision),
    previousPin = storedHostKey(before.host_key),
    pin = storedHostKey(after.host_key);
  if (
    before.inventory_only !== true ||
    after.inventory_only !== true ||
    !candidateAllowed(action, oldCandidate, before.status) ||
    !prior ||
    !revision ||
    revision === prior ||
    !previousPin?.fingerprint ||
    !pin?.fingerprint ||
    previousPin.fingerprint !== pin.fingerprint ||
    previousPin.key_type !== pin.key_type ||
    previousPin.pinned_at !== pin.pinned_at ||
    after.id !== before.id ||
    after.name !== before.name ||
    after.host !== before.host ||
    after.port !== before.port ||
    (after.status !== "unknown" &&
      after.status !== "offline" &&
      !(action === "discard" && after.status === "host_key_mismatch")) ||
    !candidateBound(oldCandidate, oldCurrent, prior) ||
    !candidateBound(reply, newCurrent, revision) ||
    !candidateBound(read, newCurrent, revision) ||
    !sameCandidate(reply, read)
  )
    return false;
  if (action === "promote")
    return (
      read.state === "absent" &&
      sameKey(oldCandidate, newCurrent) &&
      newCurrent.last_proof === null
    );
  if (!sameKey(oldCurrent, newCurrent)) return false;
  if (action === "discard") return read.state === "absent";
  if (action === "issue")
    return read.state === "local_only" && read.last_proof === null;
  return sameKey(oldCandidate, read) && !!read.last_proof;
}

export function candidateFault(error: unknown): TextKey {
  if (!(error instanceof APIError) || !error.hasWireEnvelope)
    return "candidateUncertain";
  if (error.status === 409 && error.detail.error.code === "conflict_state")
    return "candidateStale";
  const fault = serviceFault(error);
  return fault === "serviceGenericError" ? "candidateUncertain" : fault;
}
