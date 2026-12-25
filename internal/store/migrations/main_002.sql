-- Owner-approved additive v2 main.db schema; metrics.db remains v1.
-- This table is reserved for one sealed local service-key replacement candidate.
CREATE TABLE server_credential_candidate (
    server_id INTEGER PRIMARY KEY NOT NULL REFERENCES server_credential(server_id) ON DELETE CASCADE,
    public_key TEXT NOT NULL UNIQUE CHECK(length(public_key)=80 AND substr(public_key,1,12)='ssh-ed25519 ' AND substr(public_key,13) NOT GLOB '*[^A-Za-z0-9+/]*'),
    private_key_enc TEXT NOT NULL CHECK(length(private_key_enc)=99 AND substr(private_key_enc,1,3)='v1:' AND substr(private_key_enc,4) NOT GLOB '*[^A-Za-z0-9+/]*'),
    created_at TEXT NOT NULL CHECK(length(created_at)=30),
    base_fingerprint TEXT NOT NULL CHECK(length(base_fingerprint)=50 AND substr(base_fingerprint,1,7)='SHA256:' AND substr(base_fingerprint,8) NOT GLOB '*[^A-Za-z0-9+/]*'),
    base_created_at TEXT NOT NULL CHECK(length(base_created_at)=30),
    binding TEXT NOT NULL CHECK(length(binding)=64 AND binding NOT GLOB '*[^0-9a-f]*'),
    proof_outcome TEXT NOT NULL CHECK(proof_outcome IN ('','verified','unconfirmed')),
    proof_checked_at TEXT NOT NULL,
    proof_binding TEXT NOT NULL,
    proof_revision TEXT NOT NULL,
    CHECK (
        (proof_outcome='' AND proof_checked_at='' AND proof_binding='' AND proof_revision='')
        OR (proof_outcome<>'' AND length(proof_checked_at)=30
            AND length(proof_binding)=64 AND proof_binding NOT GLOB '*[^0-9a-f]*'
            AND length(proof_revision)=64 AND proof_revision NOT GLOB '*[^0-9a-f]*')
    )
);
