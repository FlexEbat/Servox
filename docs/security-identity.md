# Audit, API tokens, and single sign-on

## Audit a change

Administrators can open **Журнал аудита** and filter events by action, actor, server, result, or UTC interval. The newest event appears first. A synchronized role change records the affected account ID and its old and new panel roles. Account-targeting CLI entries identify the user by ID and the actor as CLI. The API under `/api/v1` offers the same read-only views: `GET /audit` accepts `limit` (1–200), `offset`, `action`, `actor`, `server`, `result`, `from`, and `to`; times use RFC 3339. `GET /audit/verify` reports `ok`, `ok_through`, and `first_broken`. A zero first-broken value means no broken event was found.

On the Servox machine, run `servox audit verify` against the existing private data directory. It opens the existing main database read-only; it does not initialize storage, migrate a schema, or recreate a missing metrics database. If verification reports an event number, preserve the current files and investigate before restoring from a known-good backup. Retention uses `retention.audit_days` (30–3650, default 365) and records a checkpoint for the verified, expired prefix. The chain is a local integrity check, not an external attestation.

A successful change and its audit event commit together. Failed requests and denied access are recorded separately. Audit records store fixed metadata, never request bodies, authentication codes, provider tokens, or the value of an API credential.

## Issue a token

Open **Токены API** in an enrolled account. Choose a name and a role no higher than your current role. An operator or administrator token also requires recent reauthentication. The default expiry is 90 days; a token cannot last more than 365 days. Limit it to specific CIDR ranges if possible.

Copy the full value from the creation receipt directly to the intended secret store. Servox can show the short prefix and metadata later, but not the full token. Send it only in the HTTP `Authorization: Bearer` header over TLS, without cookies. Never put it in a URL. An administrator can list or revoke all tokens; other users can manage only their own. The effective role cannot exceed the account's live role. An expired or revoked token, a disabled account, or an address outside its CIDR policy is denied.

API credentials cannot administer users, tokens, security settings, or reauthentication. They do not create browser sessions. In this version the supported bearer reads are `GET /auth/me` and, for an administrator token, the two audit endpoints.

## Configure an OpenID Connect provider

1. Set the panel's canonical public HTTPS address with `SERVOX_BASE_URL`. Register the exact `/api/v1/auth/oidc/callback` URL below that address. Use the authorization code flow with PKCE S256 and the `client_secret_basic` token-endpoint authentication method.
2. As an administrator, reauthenticate, then open **Настройки**. Set the HTTPS issuer, client ID and write-only client secret. Include the `openid` scope. Choose the name and group claims, map groups to panel roles, and decide whether new identities may be created. With an email-domain allowlist, the provider must supply a verified matching address. Servox identifies users solely by issuer and subject, never by email.
3. Save, then use the provider test button. It verifies reachability and discovery metadata, **not** a user's membership, credentials, or ability to sign in. The panel validates outbound destinations. Loopback and link-local destinations remain forbidden; `SERVOX_OUTBOUND_ALLOW_PRIVATE=1` additionally permits eligible private networks and internal DNS names.
4. Sign in through the provider in a separate browser session and confirm the mapped administrator can use the panel. Keep a working local administrator until this succeeds. Without explicit trust in the provider's MFA, local enrollment and a local second factor remain in force when required. Trusted provider reauthentication requests fresh authentication and verifies the returned authentication time.
5. Turn off local sign-in only after a fully authenticated administrator from the current provider configuration has been verified. Re-enable local sign-in before changing or disabling that configuration. Changing provider configuration invalidates its outstanding sign-ins, sessions, and API tokens.

The browser's OIDC state cookie lasts 10 minutes, is HTTP-only, host-only, and SameSite=Lax for the provider callback. On HTTPS it is Secure and uses the `__Host-` prefix and required root path; the local HTTP development cookie is scoped to the OIDC endpoint instead. Session and second-factor cookies remain SameSite=Strict. Client secrets are sealed in storage and included in atomic master-key rotation; a settings read never returns them or their ciphertext.

If the provider is unavailable, an authorized local operator with access to the private data directory and master key can run `servox admin enable-local-login` on the Servox machine and sign in with an existing active local administrator. The command restores the method; it does not create an account or print a credential.
