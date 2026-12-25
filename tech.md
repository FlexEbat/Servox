# tech.md: Servox project specification

**Version: v17** (2026-12-25)

**Based on template: t1**

**Localization: deferred**

Changelog:

- v17: explicit local staged service-key replacement: distinct sealed candidate, separately authorized one-time pinned proof, and a fresh promotion confirmation binding both public identities, card revision and current authorization. The current credential is retained until atomic local promotion; no remote installation, removal, scheduled rotation or managed session lifecycle.

- v16: the owner approved the additive main database v1 to v2 migration with a verified durable pre-upgrade backup and independent rekey coverage for the reserved service-key candidate table. Metrics remains at v1. This is storage preparation only; no key rotation, candidate issuance, activation, remote installation or new server capability is implemented.

- v15: independently opted-in one-time proof of a manually authorized, panel-owned service draft on its exact pinned literal endpoint. The dedicated account and allowlist are owner startup policy; the sealed seed is opened only for its local SSH authentication signature. The public historical result is bound to the card, pin, draft and account and committed with audit. No installation, channel, command, rotation, or activation.

- v14: separately opted-in, one-time read-only structured OS facts observation on an exact pinned literal endpoint. The only command reads the standard OS release file and kernel/architecture names; bounded parsing, current authorization and atomic audit preserve the local-card boundary. No managed connection or remote change.

- v13: bounded page-selected bulk maintenance for local cards, using one explicit reviewed set/clear request and one atomic authorization, snapshot validation, update and per-card audit transaction. No remote action or notification processing.

- v12: the local catalog add wizard now includes an explicit, optional fingerprint-inspection and pin-confirmation step using the saved card's guarded revision. Interrupted or ambiguous creation is not automatically repeated. No remote preparation or enrollment.

- v11: local historical access observations distinguish verified from unconfirmed outcomes and are committed with their terminal audit; the local identity/DNS state transitions share one conservative reducer. No automatic checks or managed access.

- v10: closed malformed draft classification across every catalog projection, bound known authorized draft failure audits, and required a verifiable secure transport for public draft reads.

- v9: explicit local-only per-card Ed25519 key drafts, sealed by the existing master-key layer; public-only projection, fresh identity and exact card confirmation for issuance/discard, and no remote installation or use.

- v8: bounded signed host-key lists for a single explicitly selected and owner-allowlisted card, selected-type reproof, per-connection authorization and DNS, and atomic mismatch transition/terminal audit without duplicate transition events.

- v7: local owners can choose optional or required second-factor enrollment. Changing the policy signs out interactive sessions without clearing existing factors or recovery codes.

- v6: atomic audited DNS observations and credential-specific ingress bounds; rejected or oversized credential requests do not enter the generic chunked pre-read.

- v5: explicit public host-key pin decisions, bounded one-time access verification, exact owner-approved DNS mappings, recorded status and dependency projections, and a local draft confirmation flow. No remote enrollment, privileged preparation, polling or forwarding. Complete-stage CI remains through 3.

- v4: added tabbed catalog details, sanitized recorded facts and an opt-in single-target public host-key inspection bound to its displayed record revision, with terminal audit even on request cancellation. Kept the complete-stage boundary at 3; no remote enrollment, trust changes, authentication or command execution.

- v3: the owner designated this English original as the sole source. Consolidated delivery status, licensing, toolchain, CI scope, the Signal Desk design and the available offline catalog. Future acceptance criteria remain intact.

- v1: first version of the Servox specification. Frozen: data schema (section 4), data API (section 5), REST contract (section 7), permission matrix (section 18), set of UI primitives (section 6). Localization is deferred until slice L.
- v2: metrics are stored under configurable policies (all series are collected, the administrator chooses what to store and how); the bastion (ProxyJump) is part of the product and off by default; external testers (Multitest) were added to the catalog; template parameters are passed as `SERVOX_PARAM_<NAME>`; settings `ssh.deny_cidrs`, `ssh.jump_enabled`, `monitor.max_db_gib`, `retention.metrics_other_days` were added; `PUT /settings/metrics-pins` was removed and `/metric-policies` was added.

---

## 0. How to read this file

This is the project's source of truth. Read it before every task and do what it says.

- Names of entities, fields, types, functions and tasks come from here. Do not invent your own variants.
- The contract you need is not here: STOP and issue a `CONTRACT GAP` block (section 13). Do not write code with an invented type.
- Only the project owner changes this file. Every contract change raises the version at the top of the file. While `Localization: deferred` is in effect there are no translations of `tech.md`; after slice L the owner updates them too (section 17).
- Work on one slice per session. Stages and slices are described in section 15; go through it from top to bottom.
- Read only `tech.md`. Translations are mirrors for humans. If they disagree, `tech.md` wins.

### Project parameters

| parameter                          | value in this project                                                                   |
| ---------------------------------- | --------------------------------------------------------------------------------------- |
| project name                       | Servox                                                                                  |
| source language of `tech.md`       | en                                                                                      |
| product and document languages     | ru, en                                                                                  |
| default product language           | ru                                                                                      |
| stack profile                      | A.2 (Go) for the server, a custom profile for the Svelte SPA (table in section 2)       |
| runtime or compiler version        | Go 1.26.12 (`go 1.26.0` and `toolchain go1.26.12` in `go.mod`), Node.js LTS 22 or newer for build tooling (`.nvmrc` pins 24) |
| task runner                        | make                                                                                    |
| CI platform                        | GitHub Actions                                                                          |
| delivery method                    | static binary (linux amd64 and arm64) with a systemd unit file; Docker image in two variants (`full` with Ansible, `slim` without it) |
| has a user interface               | yes (SPA, embedded in the binary)                                                       |
| has users and authentication       | yes                                                                                     |
| localization                       | deferred until slice L, mode set in the file header                                     |
| license                            | Apache-2.0                                                                        |

### Current implementation and verification

This is the owner's English original, not a translation. The numbered plan describes the finished product; the following is the delivery record, not a waiver of later criteria. Product localization is deferred, and the shipping interface remains Russian.

| Area | Accepted behavior |
| --- | --- |
| 0A–0B: foundation and verification | Embedded Svelte UI and Go entry point, SQLite schema, request and CSRF controls, shared interface primitives, commit and CI checks, coverage, mutation and traceability. The complete-stage gate checks real test registrations, not mentions of an ID. |
| 1: secrets | A file-backed master key, explicit warning for the environment fallback, sealed storage, recovery-safe key rotation and log redaction. Online service and CLI use the same configured key; secret values do not belong in logs or Git. |
| 2: accounts | One-time setup, local sign-in, TOTP and recovery codes, roles, profile, account management, step-up and session revocation. An expired session observed by the server stays revoked even if policy is relaxed later. |
| 3: audit and identity | Audit chain, scoped bearer tokens, optional single sign-on, role mapping and scoped security settings. A token never gains new catalog access. Local sign-in can be disabled only after a fully verified, active administrator on the current provider configuration. See the [operator procedures in section 7](#audit-api-tokens-and-single-sign-on). |
| 4: catalog, trust and constrained access verification | S4.1 (catalog metadata), S4.2 (supported signed host-key list under exact opt-in policy), S4.11 (maintenance), and S4.12 (per-card key isolation, no other keys or forwarding in the current one-time proof path) are covered. S4.3, S4.6–10, S4.13–17 are partial: bounded signed key list, explicit selected public pin/replace, one-time credential verification, distinct sealed service-key drafts with explicit one-time proof and staged local replacement, bounded access-check outcomes and durable historical manual access observations, local forget, historical facts/status/topology with explicit bounded OS facts observation, a local create/review/fingerprint wizard, and explicit local bulk maintenance. S4.4–5 and S4.18 remain unimplemented (4 covered, 11 partial, 3 unimplemented). Section 7 defines boundaries; the full server-management stage is **not complete**. |
| Later stages and release | Not certified. No deployment, release, broad load acceptance, Rocky Linux run, or branch-protection change is implied by a green current-stage build. |

**Known response-format exception:** ordinary API errors use the JSON envelope in section 7. A recovered handler panic discards buffered API headers/body, logs the request ID without the panic text and returns HTTP 500 with an empty body and the request ID in the header. Do not rely on JSON for this case; no partial response or stack trace is exposed.

**Current storage compatibility:** the owner approved the minimum additive main database schema v2 extension in section 4, with `metrics.db` retained at v1. The initial v1 initializer and refusal of future versions are still verified against real historical fixtures; the current fresh-installation contract is main v2 and metrics v1. The staged local candidate lifecycle does not complete S4.8 or change the complete-stage boundary. No stored user data is migrated in development; release rollout requires the controlled backup and readiness procedure below.

**Owner decisions:** the repository's original `LICENSE` is Apache-2.0, not a license change for third-party packages. Go is pinned to 1.26.12. The final English README belongs at the end of the documentation work. Signal Desk is the design contract in section 6. GitHub Actions is the primary CI system; Debian is required, and automatic Rocky verification is deferred, not passed. The retained manual fixture is separate from required CI. Automated accessibility evidence does not stand in for manual acceptance.

**Verified dependency baseline:** `modernc.org/sqlite v1.64.0`, `github.com/coder/websocket v1.8.17`, `golang.org/x/oauth2 v0.38.0`, `golang.org/x/crypto v0.62.0`, `golang.org/x/net v0.65.0`, `golang.org/x/text v0.45.0`, `github.com/go-jose/go-jose/v4 v4.1.9`, `github.com/prometheus/common v0.74.0`; web tooling: `vite 8.4.4`, `vitest 5.1.2`, `@vitest/coverage-v8 5.1.2`, `typescript 7.1.2`. Upgrade the paired coverage provider and test runner together. Preserve required pins for later modules even when not yet imported. A dependency PR does not certify a platform that the CI matrix does not run. The manual Rocky image stays on major version 9; the proposed major version 10 was not accepted or tested.

**Svelte type checking:** svelte-check 4.8.2 uses the official `@sveltejs/ts-content-mapper 0.2.2` with native TypeScript 7. The upstream integration is labeled experimental. Both the project and deliberate script and markup errors in an isolated component are checked; a missing mapper or a generic failure is not accepted. The strict compiler options, project includes and warnings policy stay in force.

### Deviations from the template

The template is written for websites on a single stack. Servox is a panel with long-lived connections, so the following replacements apply. They are part of the contract.

1. **SPA, JS is required.** The terminal, streaming job output and charts are impossible without JS. The template rules "works without JS", "POST with a 303 redirect", "e2e mode without JS" do not apply. In their place: a JSON API (section 7) and CSRF protection per section 18.
2. **Two languages in one repository.** Go (server) and TypeScript (SPA). The tasks in section 2 run the checks for both.
3. **Test location.** Where the template says `tests/`, read: `*_test.go` next to the code, `web/src/**/*.test.ts`, and `internal/testutil` instead of `tests/helpers`. The `e2e/` directory stays. `criteria` looks for the criterion ID in these places.
4. **Identifiers.** Integers with `AUTOINCREMENT`, exposed outwards as strings by the `parseId` rules. Strings with a double opening curly brace are forbidden in this file (the `docs` check), so formats such as Go templates and `docker --format` are written without them.
5. **Cookies and the login scheme** are described in section 18 and replace the template's general cookie settings rules.
6. **Pluralization is needed** (counters of servers and jobs, Russian language), see section 17.

---

## 1. Project

Servox is a standalone web panel for managing a fleet of Linux servers (up to 100) over SSH. The administrator adds a server by password or key, the panel issues the server a unique key of its own, pins the host key fingerprint and from then on works only with that key. From the panel you can open a terminal in the browser, run a script on one server or on all of them at once (with a canary, rollback and protection against losing access), collect metrics via `node_exporter`, receive alerts, run Ansible playbooks, manage Docker, and configure schedules and event-driven automation. Users: a small team of administrators (1-10 people) with the roles admin, operator, viewer. The panel runs anywhere: a home server, a VPS, a local network, behind a VPN or WireGuard, on the public internet.

Goal: a finished product, not an MVP. It covers the entire feature list below, survives upgrades and failures, and has documentation, translations and a release pipeline. Non-goals: replacing Ansible or Terraform (Servox runs Ansible but does not reimplement it); managing Windows; integrations with cloud providers, Terraform and SaaS (except notification channels and OIDC login); a cloud service and multi-tenancy; an agent on servers other than `node_exporter`; backups of server data; a native mobile app (responsive web only); login via WebAuthn and passkeys; approval of actions by a second person (four eyes). All of these are candidates for future versions.

Feature list (each becomes a slice or part of a slice in section 15):

1. Master key and encryption of secrets in storage.
2. Authentication (password and 2FA), users, roles, sessions, lockout on brute force.
3. Audit log with a hash chain, API tokens, OIDC login (SSO).
4. Servers: adding by password or key, automatic key issuance, host key pinning (TOFU), key rotation, groups, countries, tags, maintenance mode, removal with key revocation, bastion (ProxyJump, off by default).
5. Scripts: templates, variables, jobs, history, streaming output, idempotency.
6. Mass operations: parallelism, canary, stop rules, dry-run, rollback, protection against losing access, confirmations.
7. Catalog of built-in templates (system, SSH, firewall, Docker, disks, network, services) and external server testers (Multitest: IP Region, Censorcheck, YABS and others).
8. SSH terminal in the browser.
9. Monitoring: `node_exporter` installation, collection of all metrics through an SSH tunnel, charts, retention policies that the administrator chooses and edits, data rotation.
10. Alerts: rules with configurable thresholds, Telegram, Matrix, email and webhook channels, deduplication, quiet hours, escalation.
11. Docker: containers, logs, compose, images, volumes, networks, events.
12. Ansible: projects (built-in and from git), inventory from the panel, running, sandbox.
13. Automation: schedules (cron), event triggers, job chains with loop protection.
14. Fleet overview: status dashboard, live updates, search.
15. Operational readiness, documentation, localization (ru, en), release (slices E, D, L, R).

Environment and trust. The panel stores the private SSH keys and access passwords for all servers, so compromising it is equivalent to root access to the fleet. Only the panel's users have access to it; the panel's network is considered hostile (the public internet is possible). Threats: password guessing, XSS and CSRF, SSRF through configurable URLs, injection into commands and queries, a malicious or compromised operator, a managed server that attacks the panel (output with escape sequences, host key substitution, huge output), theft of the data file or a backup, the supply chain. The full threat model is in section 18.

Non-functional requirements. Reference environment: 2 vCPU, 2 GiB RAM, SSD, Linux amd64.

| requirement          | value                                                                                                                                                       |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| data volume          | 100 servers, 1000 job runs per day, job history 90 days, metrics: all exporter series are collected (about 1000 per server), the core (about 60 series) is stored at a 60 s step, the rest by default at a 5-minute step for 7 days (about 7 GiB at 100 servers), the metrics database cap is 10 GiB, retention policies are configurable       |
| response time        | list of 100 servers and fleet summary: at most 150 ms (p95); other API operations without SSH: at most 200 ms (p95); a 24-hour metrics query: at most 300 ms (p95) |
| terminal latency     | the panel adds at most 30 ms to input-output latency                                                                                                        |
| concurrency          | 100 persistent SSH connections, 50 simultaneous runs on servers, 20 UI clients with live updates and 10 open terminals without errors                       |
| panel resources      | RSS at most 512 MiB with 100 servers under monitoring, idle CPU below 15% on the reference environment                                                      |
| platforms and browsers | panel: Linux amd64 and arm64; managed servers: Debian 11+, Ubuntu 20.04+, RHEL 8+ family (for templates that declare it); browsers: the last two versions of Chrome, Firefox, Safari, Edge; width from 320 px |
| service availability | a panel restart does not interrupt jobs running on servers (they live separately), state is restored within 60 s, planned shutdown drains for up to 30 s    |
| upgrade              | from any release of the same major version; migrations are forward-only, with an automatic copy made beforehand                                             |
| backup               | `main.db` (data and encrypted secrets) via the SQLite online copy; metrics by flag; the master key is not part of the copy and is stored separately         |
| observability        | structured log, `/healthz`, `/readyz`, version, the panel's own metrics `/metrics`, audit log                                                                |

> Hint: non-goals guard against sprawl. Every "do not do" item in the slices must follow from here or from the slice's own constraints.

---

## 2. Stack

- Runtime: Go 1.26.12; `go.mod` sets the language version to `1.26.0` and pins `toolchain go1.26.12`. SPA build: Node.js LTS 22 or newer (currently 24 in `.nvmrc`); Node is not part of the shipped artifact.
- Language and framework: Go and the standard library (`net/http`, `log/slog`, `embed`) for the server; TypeScript, Svelte 5 and Vite for the SPA. The finished SPA is built into static files and embedded in the binary via `embed`.
- Storage: SQLite (the cgo-free driver `modernc.org/sqlite`, WAL mode), two files: `main.db` (data) and `metrics.db` (time series). The directory comes from the environment variable `SERVOX_DATA_DIR`.
- Go dependencies and their purpose: `golang.org/x/crypto` (ssh, argon2, chacha20poly1305, hkdf), `github.com/pkg/sftp` (file upload), `github.com/coder/websocket` (terminal), `github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2` (SSO), `github.com/pquerna/otp` (TOTP), `rsc.io/qr` (QR for TOTP), `github.com/prometheus/common` (metrics format parsing), `github.com/robfig/cron/v3` (cron parsing), `gopkg.in/yaml.v3` (templates, playbooks). Mail goes through `net/smtp` from the standard library, Docker through the CLI on the server over SSH, SSH only through `x/crypto/ssh`.
- SPA dependencies: `svelte`, `vite`, `typescript`, `@xterm/xterm` with `@xterm/addon-fit`, `uplot` (charts), `codemirror` (script and playbook editor) with `@codemirror/lang-yaml` and `@codemirror/legacy-modes` (shell). Tests and checks: `vitest`, `@playwright/test`, `@axe-core/playwright`, `eslint`, `prettier`, `svelte-check`.
- A new dependency appears only through a `CONTRACT GAP`. Forbidden: ORMs, UI frameworks and component libraries, CSS frameworks, state managers, the Docker SDK, calling the system `ssh` (except for Ansible and git), template engines with unescaped output.

Environment variables (contract, defaults in parentheses):

| variable                         | purpose                                                                                                                     |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `SERVOX_DATA_DIR`                | data directory (`/var/lib/servox`, `/data` in the image)                                                                    |
| `SERVOX_LISTEN`                  | listen address (`127.0.0.1:8080`)                                                                                           |
| `SERVOX_BASE_URL`                | public address of the panel: Origin check, links in notifications, OIDC (required when the address is non-empty and not loopback) |
| `SERVOX_TLS_CERT`, `SERVOX_TLS_KEY` | paths to the certificate and key for built-in TLS (empty: no TLS)                                                        |
| `SERVOX_BEHIND_PROXY`            | `1`: the panel is behind a reverse proxy, TLS is terminated outside (`0`)                                                   |
| `SERVOX_TRUSTED_PROXIES`         | list of CIDRs of proxies whose `X-Forwarded-*` headers are trusted (empty)                                                  |
| `SERVOX_ALLOW_INSECURE_HTTP`     | `1`: allow listening outside loopback without TLS and without a proxy (`0`)                                                 |
| `SERVOX_MASTER_KEY_FILE`         | path to the master key file (section 18); systemd's `$CREDENTIALS_DIRECTORY/master_key` is checked first                    |
| `SERVOX_MASTER_KEY`              | master key in base64, a fallback with a warning in the log                                                                  |
| `SERVOX_SERVICE_USER`            | name of the user the panel creates on servers (`servox`)                                                                    |
| `SERVOX_MAX_BODY_BYTES`          | request body limit (`1048576`)                                                                                              |
| `SERVOX_JOBS_MAX_PARALLEL`       | global cap on simultaneous runs on servers (`50`)                                                                           |
| `SERVOX_ANSIBLE_BIN`             | path to `ansible-playbook` (searched in PATH)                                                                               |
| `SERVOX_ANSIBLE_SANDBOX`         | `auto`, `required` or `off` (`auto`)                                                                                        |
| `SERVOX_OUTBOUND_ALLOW_PRIVATE`  | `1`: allow the panel's outbound requests (webhook, OIDC, git) to private networks (`0`)                                     |
| `SERVOX_HOSTKEY_TARGETS`        | optional exact private/loopback IP:port allowlist for manual public-key inspection, pin acceptance and one-time access verification (default empty; at most 16 distinct canonical pairs) |
| `SERVOX_SERVICE_VERIFY_TARGETS` | optional independent startup subset of `SERVOX_HOSTKEY_TARGETS` for one-time drafted service-key authentication proof (default empty; at most 16 distinct canonical literal pairs; `SERVOX_SERVICE_USER` must be a dedicated non-root account) |
| `SERVOX_FACTS_TARGETS` | optional independent startup subset of `SERVOX_HOSTKEY_TARGETS` for the one-time fixed read-only OS facts operation (default empty; distinct canonical literal pairs only) |
| `SERVOX_HOSTKEY_NAMES` | optional exact canonical ASCII DNS name:port=independently allowed private/loopback IP:port mappings (default empty; at most 16 distinct names) |
| `SERVOX_LOG_LEVEL`, `SERVOX_LOG_FORMAT` | `info`; `json` or `text` (`json`)                                                                                    |

Check commands. Task names are the same in any stack. Every task is run through `make`.

| task          | what it does                                                         | command                                                                                                                  |
| ------------- | -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `fmt`         | formatting check without changes                                     | `test -z "$(gofmt -l .)" && npm --prefix web run fmt`                                                                    |
| `fmt-write`   | formatting with changes                                              | `gofmt -w . && npm --prefix web run fmt-write`                                                                           |
| `lint`        | static analysis, including the security rules of section 18          | `golangci-lint run` (enable `gosec`, `errcheck`, `staticcheck`, `godox`, `forbidigo`, `depguard`) and `npm --prefix web run lint` |
| `types`       | type checking, warnings treated as errors                            | `go vet ./... && go build ./...` and `npm --prefix web run types` (`svelte-check --fail-on-warnings`)                    |
| `test`        | unit, integration and property tests                                 | `go test -race ./...` and `npm --prefix web run test` (`vitest run`)                                                     |
| `cov`         | the same tests with coverage and the thresholds of section 9         | `go test -race -coverprofile=coverage.out ./...` with a `go-test-coverage` check, `vitest run --coverage`                |
| `docs`        | `scripts/check-docs` (section 17)                                    | `go run ./scripts/check-docs`                                                                                            |
| `criteria`    | `scripts/check-criteria` (section 9)                                 | `go run ./scripts/check-criteria`                                                                                        |
| `commit`      | `scripts/check-commit-msg` (section 11)                              | `go run ./scripts/check-commit-msg`                                                                                      |
| `build`       | build of the shipped artifact                                        | `npm --prefix web ci && npm --prefix web run build && CGO_ENABLED=0 go build -trimpath -o bin/servox ./cmd/servox`      |
| `integration` | tests with a real sshd in containers (`testhost`), Docker required   | `go test -tags=integration ./...`                                                                                        |
| `e2e`         | end-to-end tests of the built binary in a browser                    | `npx --prefix e2e playwright test` (Chromium, `@axe-core/playwright`)                                                    |
| `mut`         | mutation testing of pure modules                                     | `gremlins unleash` with an efficacy threshold of 80%                                                                     |
| `audit`       | dependency vulnerabilities                                           | `govulncheck ./...` and `npm --prefix web audit --omit=dev --audit-level=high`                                           |
| `secrets`     | search for secrets in the repository and its history                 | `gitleaks detect`                                                                                                        |
| `hooks`       | installation of git hooks                                            | `lefthook install`                                                                                                       |
| `gate`        | composite: `fmt`, `lint`, `types`, `docs`, `criteria`, `cov`         | composite                                                                                                                |
| `gate-full`   | composite: `gate`, `build`, `integration`, `e2e`                     | composite                                                                                                                |

The scripts `check-docs`, `check-criteria`, `check-commit-msg` are written in Go. Their behavior is described in sections 9, 11 and 17, and each has its own tests (slice 0B).

---

## 3. Folder structure

```
.github/workflows/ci.yml, release.yml
.github/dependabot.yml, ISSUE_TEMPLATE/, PULL_REQUEST_TEMPLATE.md
go.mod, go.sum, .nvmrc, Makefile
.golangci.yml, lefthook.yml, .gitleaks.toml, .gitignore, .dockerignore
Dockerfile                        targets: full (with Ansible), slim
deploy/servox.service             systemd unit
LICENSE                           Apache-2.0
tech.md  + translations           section 17, translations are created by slice L
README, CONTRIBUTING, SECURITY, CHANGELOG  + translations
cmd/servox/main.go                subcommands: serve, keygen, rekey, admin, backup, audit, healthcheck, version
internal/config/                  parsing and validation of environment variables
internal/store/                   db.go, migrate.go, mapper.go, migrations/*.sql, one file per aggregate (users.go, servers.go, jobs.go, alerts.go, audit.go, metrics.go, ...)
internal/validate/                pure validation and parseId
internal/secrets/                 masterkey.go, seal.go, redact.go
internal/auth/                    password.go, totp.go, session.go, lockout.go, oidc.go, tokens.go, rbac.go
internal/audit/                   chain.go
internal/netguard/                outbound requests: address checks, limits
internal/sshx/                    pool.go, hostkey.go, bootstrap.go, exec.go, runwrap.go, shellquote.go, tunnel.go, pty.go, sftp.go
internal/jobs/                    engine.go, queue.go, mutex.go, rollout.go, safeapply.go, output.go, retention.go
internal/catalog/                 loader.go, templates/*.yaml (built-in templates)
internal/monitor/                 exporter.go, scrape.go, core.go, rollup.go, checks.go
internal/alerts/                  rules.go, state.go, escalation.go, quiet.go, notify/{telegram,matrix,email,webhook}.go
internal/docker/                  parse.go, ops.go, events.go
internal/ansible/                 project.go, inventory.go, run.go, sandbox.go
internal/automation/              cron.go, scheduler.go, triggers.go, workflow.go, guards.go
internal/httpapi/                 router.go, middleware.go, errors.go, headers.go, cookies.go, safe_redirect.go, sse.go, ws.go, handlers_*.go
internal/i18n/                    i18n.go, ru.go, en.go (server texts: notifications, errors)
internal/testutil/                factories, fake SSH server, fake clocks
web/                              SPA
  package.json, vite.config.ts, svelte.config.js, tsconfig.json
  src/lib/ui/                     primitives of section 6
  src/lib/api.ts, stores.ts
  src/i18n/ru.ts, en.ts           dictionaries
  src/routes/                     screens of section 6
e2e/                              Playwright: scenarios, fixtures
testhost/Dockerfile               Debian image with sshd, sudo and systemd for integration
scripts/
  check-docs/main.go              check of document translations
  check-criteria/main.go          traceability of acceptance criteria to tests
  check-commit-msg/main.go        commit format
```

> Hint: spell out the tree down to files. The rule "no files beyond the tree" works only on a complete tree.

Placement rules:

- Layers are not skipped: HTTP handlers do not touch the storage directly, all data access goes through `internal/store`. Work with `database/sql` and the driver lives only there.
- All SSH lives in `internal/sshx`. The command line of a remote command is built only from constants; data goes through stdin, SFTP or the script's environment variables (section 18).
- `os/exec` is allowed only in `internal/ansible` (running `ansible-playbook`, `bwrap`, `git`) and in `scripts/`.
- Outbound HTTP requests go only through `internal/netguard`.
- Pure logic (validation, `quoteShell`, cron, the alert state machine, the rollout planner, masking, metric formulas, Prometheus text parsing) is separate from input-output and is tested without SQLite and without the network.
- UI texts live only in the dictionaries `web/src/i18n`, server texts (notifications, error codes) only in `internal/i18n`.
- Files beyond this tree are not created. A new file is needed: `CONTRACT GAP`.

---

## 4. Data contract (frozen after slice 0A)

Conventions: names in `snake_case` in storage, the API and Go structs (`json` tags). Time is stored as an ISO 8601 UTC string with `Z` (`2026-12-19T10:00:00Z`), booleans as `INTEGER 0/1`, enumerations as `TEXT` with `CHECK`. Integer `id`s use `AUTOINCREMENT` and are never reused. `*_enc` columns hold a sealed secret of the form `v1:<base64>` (slice 1) and are never returned by the API. Foreign keys are enabled (`PRAGMA foreign_keys=ON`). Go structs mirror the tables one to one; enumerations are string types with constants.

```go
type Role string          // "admin" | "operator" | "viewer"
type Locale string        // "ru" | "en"  (LOCALES)
type Theme string         // "system" | "light" | "dark"
type ServerStatus string  // "provisioning" | "online" | "offline" | "unknown" | "error" | "host_key_mismatch" | "auth_failed"
type PrivilegeMode string // "sudo" | "root" | "none"
type JobKind string       // "script" | "builtin_op" | "docker_op" | "ansible"
type JobStatus string     // "pending" | "running" | "waiting_canary" | "succeeded" | "failed" | "partial" | "cancelled" | "expired" | "dry_run"
type RunStatus string     // "queued" | "running" | "succeeded" | "failed" | "skipped" | "cancelled" | "unknown" | "expired" | "rolled_back"
type Severity string      // "info" | "warning" | "critical"
type AlertState string    // "firing" | "resolved"
type ChannelKind string   // "telegram" | "matrix" | "email" | "webhook"
```

The run status `unknown` is called "Undetermined" in the UI: the result on the server is unknown (connection lost, no traces of execution).

### Users and access

| table `user`          | type    | constraints                                                                        |
| --------------------- | ------- | ---------------------------------------------------------------------------------- |
| `id`                  | INTEGER | PK                                                                                 |
| `username`            | TEXT    | unique, case-insensitive                                                           |
| `display_name`        | TEXT    |                                                                                    |
| `email`               | TEXT    | empty or an address                                                                |
| `role`                | TEXT    | `Role`                                                                             |
| `auth_source`         | TEXT    | `local` or `oidc`                                                                  |
| `password_hash`       | TEXT    | argon2id PHC string, empty for `oidc`                                              |
| `must_change_password`| INTEGER |                                                                                    |
| `totp_secret_enc`     | TEXT    | empty until 2FA is set up                                                          |
| `totp_enabled`        | INTEGER |                                                                                    |
| `totp_last_step`      | INTEGER | last accepted time step (protection against code replay)                           |
| `oidc_issuer`, `oidc_subject` | TEXT | unique together, if set                                                       |
| `locale`, `theme`     | TEXT    | `Locale`, `Theme`                                                                  |
| `timezone`            | TEXT    | IANA name, `UTC` by default                                                        |
| `disabled`            | INTEGER |                                                                                    |
| `failed_logins`, `lock_level` | INTEGER | counter of consecutive failures, lockout level                             |
| `locked_until`        | TEXT    | empty or a time                                                                    |
| `password_changed_at`, `last_login_at`, `created_at`, `updated_at` | TEXT |                                              |

| table `recovery_code`   | type    | constraints                        |
| ----------------------- | ------- | ---------------------------------- |
| `id`, `user_id`         | INTEGER | PK, FK `user` ON DELETE CASCADE    |
| `code_hmac`             | TEXT    | HMAC-SHA-256 of the code           |
| `used_at`               | TEXT    | empty until used                   |

| table `session`    | type    | constraints                                                  |
| ------------------ | ------- | ------------------------------------------------------------ |
| `id`               | TEXT    | PK, SHA-256 of the token in hex                              |
| `user_id`          | INTEGER | FK `user` ON DELETE CASCADE                                  |
| `created_at`, `last_seen_at`, `expires_at` | TEXT |                                          |
| `step_up_until`    | TEXT    | empty or a time                                              |
| `ip`, `user_agent` | TEXT    | truncated to 64 and 200 characters                           |

| table `api_token`   | type    | constraints                                                       |
| ------------------- | ------- | ----------------------------------------------------------------- |
| `id`, `user_id`     | INTEGER | PK, FK `user` ON DELETE CASCADE                                   |
| `name`              | TEXT    | unique per user                                                   |
| `prefix`            | TEXT    | first 8 characters of the token, for display                      |
| `token_hash`        | TEXT    | SHA-256 in hex, unique                                            |
| `role`              | TEXT    | `Role`, not higher than the owner's role                          |
| `ip_allowlist`      | TEXT    | JSON array of CIDRs, empty: no restriction                        |
| `expires_at`        | TEXT    | required                                                          |
| `last_used_at`, `revoked_at`, `created_at` | TEXT |                                                 |

| table `login_attempt`   | type    | constraints                                       |
| ----------------------- | ------- | ------------------------------------------------- |
| `ip`                    | TEXT    | PK together with `window_start`                   |
| `window_start`          | TEXT    | start of the one-minute window                    |
| `count`                 | INTEGER |                                                   |

### Servers

| table `server_group`   | type    | constraints                       |
| ---------------------- | ------- | --------------------------------- |
| `id`                   | INTEGER | PK                                |
| `name`                 | TEXT    | unique, case-insensitive          |
| `position`             | INTEGER | display order                     |

| table `server`           | type    | constraints                                                                  |
| ------------------------ | ------- | ---------------------------------------------------------------------------- |
| `id`                     | INTEGER | PK                                                                           |
| `name`                   | TEXT    | unique, case-insensitive                                                     |
| `host`, `port`           | TEXT, INTEGER | name or IP, port 1-65535                                               |
| `group_id`               | INTEGER | FK `server_group` ON DELETE SET NULL                                         |
| `country`                | TEXT    | empty or ISO 3166-1 alpha-2 in capitals                                      |
| `description`            | TEXT    |                                                                              |
| `status`                 | TEXT    | `ServerStatus`                                                               |
| `last_error`             | TEXT    | error code, not text                                                         |
| `privilege_mode`         | TEXT    | `PrivilegeMode`                                                              |
| `jump_server_id`         | INTEGER | FK `server` ON DELETE RESTRICT; empty: direct connection; the bastion is another panel server, a chain of one hop |
| `host_key_type`, `host_key_fingerprint` | TEXT | pinned key, fingerprint `SHA256:...`                              |
| `host_key_pinned_at`     | TEXT    |                                                                              |
| `os_id`, `os_version`, `kernel`, `arch` | TEXT | determined on connection, stripped of control characters            |
| `exporter_state`         | TEXT    | `none`, `installing`, `running`, `down`, `failed`                            |
| `exporter_version`       | TEXT    |                                                                              |
| `terminal_enabled`       | INTEGER | 1 by default                                                                 |
| `maintenance_until`      | TEXT    | empty or a time                                                              |
| `last_seen_at`, `created_at`, `updated_at` | TEXT |                                                                      |

| table `server_tag`   | type    | constraints                          |
| -------------------- | ------- | ------------------------------------ |
| `server_id`          | INTEGER | FK `server` ON DELETE CASCADE        |
| `tag`                | TEXT    | PK together with `server_id`, lower case |

| table `server_credential`   | type    | constraints                                                         |
| --------------------------- | ------- | ------------------------------------------------------------------- |
| `server_id`                 | INTEGER | PK, FK `server` ON DELETE CASCADE                                   |
| `public_key`                | TEXT    | ed25519 in authorized_keys format                                   |
| `private_key_enc`           | TEXT    | sealed key                                                          |
| `created_at`, `rotate_after` | TEXT   |                                                                     |
| `prev_public_key`           | TEXT    | during rotation, otherwise empty                                    |

| table `server_credential_candidate` | type | constraints |
| --- | --- | --- |
| `server_id` | INTEGER | PK NOT NULL, FK `server_credential(server_id)` ON DELETE CASCADE; at most one candidate for an existing credential |
| `public_key` | TEXT | unique, canonical Ed25519 public wire metadata; 80 characters, fixed algorithm prefix and unpadded public base64 |
| `private_key_enc` | TEXT | independently sealed 32-byte candidate seed, exact current v1 ciphertext envelope shape; never an API field |
| `created_at`, `base_created_at` | TEXT | canonical UTC creation timestamps with nine fractional digits |
| `base_fingerprint` | TEXT | canonical current public SHA256 fingerprint |
| `binding` | TEXT | lowercase 64-hex digest binding the original card, endpoint, pin and draft identities |
| `proof_outcome` | TEXT | empty, `verified`, or `unconfirmed`; historical only |
| `proof_checked_at`, `proof_binding`, `proof_revision` | TEXT | all empty without an observation; otherwise canonical UTC observation timestamp and two lowercase 64-hex digests |

This owner-approved v2 table now stores one explicitly staged local candidate per current local draft, with canonical metadata and cross-table public-key uniqueness checked atomically. The proof is bound to both draft identities and the current endpoint and authorization. No additional schema change is made. Its separate encrypted seed uses purpose `server_credential_candidate.private_key_enc` and the existing binary record-ID AAD with the numeric server ID. The existing per-card credential keeps purpose `server_credential.private_key_enc`; ciphertext is never copied across purposes. On v2 rekey the candidate column is explicitly included alongside every existing sealed column and the master-key check in the same transaction. The historical v1 rekey uses the original column set and never upgrades the schema. Legacy credential operations on an already validated v1 storage handle use the historical current-draft query and status handling without touching the v2 candidate table; no candidate operation is available on v1. The validated storage version, not a failed SQL query, selects the path. Missing v2 candidate storage or an unknown version never activates the legacy mutation path.

| table `host_check`   | type    | constraints                                                             |
| -------------------- | ------- | ----------------------------------------------------------------------- |
| `server_id`, `kind`  | INTEGER, TEXT | PK pair; `kind`: `pending_updates`, `pending_security_updates`, `reboot_required` |
| `value`              | INTEGER | a number or 0/1                                                         |
| `checked_at`         | TEXT    |                                                                         |

| table `metric_policy`   | type    | constraints                                                                                  |
| ----------------------- | ------- | -------------------------------------------------------------------------------------------- |
| `id`, `name`            | INTEGER, TEXT | `name` is unique                                                                       |
| `builtin`               | INTEGER | built-in rules (`core`, `all-other`) cannot be deleted                                       |
| `scope_type`, `scope_id` | TEXT, INTEGER | `global`, `group`, `server`; `scope_id` is empty for `global`                          |
| `match_name`            | TEXT    | glob over the series name (`*`, `?`), for example `node_network_*`                           |
| `match_labels`          | TEXT    | JSON: label and value glob, empty: any                                                       |
| `action`                | TEXT    | `store` or `skip`                                                                            |
| `resolution`            | TEXT    | `raw` (collection step) or `5m` (average, minimum, maximum)                                  |
| `retention_days`        | INTEGER | empty: the default setting                                                                   |
| `enabled`, `position`   | INTEGER | order within the scope                                                                       |
| `created_at`, `updated_at` | TEXT |                                                                                              |

### Scripts, variables, jobs

| table `template`       | type    | constraints                                                                           |
| ---------------------- | ------- | ------------------------------------------------------------------------------------- |
| `id`, `slug`           | INTEGER, TEXT | `slug` is unique                                                                |
| `kind`                 | TEXT    | `builtin` or `custom` (built-in ones are loaded from `internal/catalog` at startup)   |
| `title`, `description`, `category` | TEXT | for built-in ones, dictionary keys                                         |
| `interpreter`          | TEXT    | `bash` or `sh`                                                                        |
| `body`, `check_body`, `rollback_body` | TEXT | script, check script (dry-run), rollback script                            |
| `params`               | TEXT    | JSON array of parameter descriptions                                                  |
| `min_role`             | TEXT    | `operator` or `admin`                                                                 |
| `os_family`            | TEXT    | JSON array: `debian`, `rhel`, empty: any                                              |
| `read_only`, `dangerous`, `idempotent`, `needs_privilege`, `safe_apply`, `external_code` | INTEGER | flags; `external_code`: the script downloads and executes code from the internet |
| `timeout_seconds`      | INTEGER | 300 by default                                                                        |
| `version`, `created_by`, `created_at`, `updated_at` | INTEGER, INTEGER, TEXT, TEXT | `created_by` FK `user` ON DELETE SET NULL |

Parameter description (JSON): `{name, type, label_key, required, default, enum_values, max_length}`, `type` one of `string`, `int`, `bool`, `enum`, `secret`.

| table `variable`   | type    | constraints                                                                  |
| ------------------ | ------- | ---------------------------------------------------------------------------- |
| `id`               | INTEGER | PK                                                                           |
| `name`             | TEXT    | `^[A-Z][A-Z0-9_]{0,63}$`                                                     |
| `scope_type`       | TEXT    | `global`, `group`, `server`                                                  |
| `scope_id`         | INTEGER | empty for `global`; the triple (`name`, `scope_type`, `scope_id`) is unique  |
| `value_enc`        | TEXT    | the value is always sealed                                                   |
| `is_secret`        | INTEGER | secret: the value is not shown and is masked in output                       |
| `updated_by`, `updated_at` | INTEGER, TEXT |                                                                    |

| table `job`          | type    | constraints                                                                                         |
| -------------------- | ------- | --------------------------------------------------------------------------------------------------- |
| `id`                 | INTEGER | PK                                                                                                  |
| `idempotency_key`    | TEXT    | unique if set; kept for 24 hours                                                                    |
| `request_hash`       | TEXT    | SHA-256 of the request body, for replay checking                                                    |
| `kind`, `status`     | TEXT    | `JobKind`, `JobStatus`                                                                              |
| `title`              | TEXT    |                                                                                                     |
| `template_id`        | INTEGER | FK `template` ON DELETE SET NULL                                                                    |
| `body_snapshot`      | TEXT    | the script as of launch time                                                                        |
| `params`, `targets`, `options` | TEXT | JSON: parameters (secrets sealed), snapshot of the targets, rollout options                  |
| `source`             | TEXT    | `manual`, `api`, `schedule`, `automation`, `workflow`                                               |
| `actor_type`         | TEXT    | `user`, `token`, `system`                                                                           |
| `actor_id`, `actor_name` | INTEGER, TEXT | identifier and name as of launch time                                                         |
| `trace_id`, `depth`, `parent_job_id` | TEXT, INTEGER, INTEGER | automation chains                                                              |
| `created_at`, `started_at`, `finished_at` | TEXT |                                                                                            |

`options` (JSON): `parallelism` (1-50, 10 by default), `canary_count`, `canary_wait_seconds`, `canary_confirm`, `stop_after_failures`, `abort_running_on_stop`, `timeout_seconds`, `offline_policy` (`queue` or `skip`), `queue_ttl_seconds`, `dry_run`, `rollback_on_failure`, `safe_apply_seconds`.

| table `job_run`      | type    | constraints                                                                                  |
| -------------------- | ------- | -------------------------------------------------------------------------------------------- |
| `id`, `job_id`       | INTEGER | PK, FK `job` ON DELETE CASCADE                                                               |
| `server_id`          | INTEGER | FK `server` ON DELETE SET NULL                                                               |
| `server_name`        | TEXT    | name as of launch time                                                                       |
| `attempt`            | INTEGER | from 1; the triple (`job_id`, `server_id`, `attempt`) is unique                              |
| `status`             | TEXT    | `RunStatus`                                                                                  |
| `exit_code`          | INTEGER | empty until finished                                                                         |
| `error_code`         | TEXT    | `timeout`, `unreachable`, `canary_failed`, `stop_rule`, `offline`, `auto_rollback`, and so on |
| `output_truncated`   | INTEGER |                                                                                              |
| `queued_at`, `started_at`, `finished_at` | TEXT |                                                                                      |

| table `job_output`   | type    | constraints                                                |
| -------------------- | ------- | ---------------------------------------------------------- |
| `run_id`, `seq`      | INTEGER | PK pair, FK `job_run` ON DELETE CASCADE                    |
| `stream`             | TEXT    | `stdout` or `stderr`                                       |
| `data`               | TEXT    | already cleaned and masked                                 |
| `at`                 | TEXT    |                                                            |

### Automation

| table `schedule`   | type    | constraints                                                                              |
| ------------------ | ------- | ---------------------------------------------------------------------------------------- |
| `id`, `name`       | INTEGER, TEXT | `name` is unique                                                                   |
| `cron`, `timezone` | TEXT    | expression, IANA name                                                                    |
| `enabled`          | INTEGER |                                                                                          |
| `action`           | TEXT    | JSON: `{type: "job"\|"workflow", ...}`                                                   |
| `misfire_policy`   | TEXT    | `skip` or `run_once`                                                                     |
| `concurrency`      | TEXT    | `skip_if_running` or `allow`                                                             |
| `next_run_at`, `last_run_at`, `created_by`, `created_at`, `updated_at` | TEXT, TEXT, INTEGER, TEXT, TEXT |               |

| table `workflow`        | type    | constraints                                                                                   |
| ----------------------- | ------- | --------------------------------------------------------------------------------------------- |
| `id`, `name`            | INTEGER, TEXT | `name` is unique                                                                        |
| `steps`                 | TEXT    | JSON array of up to 20 steps: `{kind: "job"\|"notify"\|"wait", run_if, on_failure, spec}`     |
| `created_by`, `created_at`, `updated_at` | INTEGER, TEXT, TEXT |                                                                  |

| table `workflow_run`   | type    | constraints                                                          |
| ---------------------- | ------- | -------------------------------------------------------------------- |
| `id`, `workflow_id`    | INTEGER | PK, FK `workflow` ON DELETE CASCADE                                  |
| `status`               | TEXT    | `running`, `succeeded`, `failed`, `cancelled`                        |
| `current_step`         | INTEGER |                                                                      |
| `context`              | TEXT    | JSON: targets and event fields                                       |
| `trace_id`, `depth`    | TEXT, INTEGER |                                                                |
| `created_at`, `finished_at` | TEXT |                                                                   |

| table `automation_rule`   | type    | constraints                                                                                   |
| ------------------------- | ------- | --------------------------------------------------------------------------------------------- |
| `id`, `name`              | INTEGER, TEXT | `name` is unique                                                                        |
| `enabled`                 | INTEGER |                                                                                               |
| `trigger_type`            | TEXT    | `alert_firing`, `alert_resolved`, `job_finished`, `server_online`, `server_offline`, `server_rebooted`, `host_key_changed` |
| `trigger_filter`          | TEXT    | JSON: server selector, alert rule id, statuses, template                                      |
| `action`                  | TEXT    | JSON: `{type: "job"\|"workflow"\|"notify", ...}`                                              |
| `cooldown_seconds`, `max_runs_per_hour` | INTEGER | 300 and 3 by default                                                          |
| `consecutive_failures`    | INTEGER | for the circuit breaker                                                                       |
| `created_by`, `created_at`, `updated_at` | INTEGER, TEXT, TEXT |                                                                     |

| table `event_seen`   | type    | constraints                                           |
| -------------------- | ------- | ----------------------------------------------------- |
| `event_id`           | TEXT    | PK; marker that an event was processed (exactly once) |
| `rule_id`            | INTEGER | PK together with `event_id`                           |
| `at`                 | TEXT    |                                                       |

### Alerts

| table `alert_rule`   | type    | constraints                                                                                   |
| -------------------- | ------- | --------------------------------------------------------------------------------------------- |
| `id`, `name`         | INTEGER, TEXT | `name` is unique                                                                        |
| `enabled`            | INTEGER |                                                                                               |
| `kind`               | TEXT    | `server_unreachable`, `exporter_down`, `host_key_changed`, `metric_threshold`, `disk_fill_prediction`, `systemd_unit_failed`, `docker_container_down`, `reboot_required`, `pending_security_updates`, `tls_cert_expiry`, `tcp_port_closed`, `job_failed`, `key_rotation_failed` |
| `selector`           | TEXT    | JSON: `{server_ids, group_ids, tags, countries}`, empty: all servers                          |
| `params`             | TEXT    | JSON of the kind's parameters (threshold, operator, metric, unit name, container name pattern, and so on) |
| `for_seconds`, `resolve_after_seconds` | INTEGER | 0 and 60 by default                                                         |
| `severity`           | TEXT    | `Severity`                                                                                    |
| `repeat_seconds`     | INTEGER | 0: do not repeat                                                                              |
| `escalation_id`      | INTEGER | FK `escalation_policy` ON DELETE SET NULL                                                     |
| `channel_ids`        | TEXT    | JSON array of channels of the first step                                                      |
| `created_at`, `updated_at` | TEXT |                                                                                            |

| table `alert`      | type    | constraints                                                                            |
| ------------------ | ------- | -------------------------------------------------------------------------------------- |
| `id`, `rule_id`    | INTEGER | PK, FK `alert_rule` ON DELETE CASCADE                                                  |
| `server_id`        | INTEGER | FK `server` ON DELETE SET NULL                                                         |
| `fingerprint`      | TEXT    | `rule_id:server_id:subject`; unique for an open alert                                  |
| `state`            | TEXT    | `AlertState`                                                                           |
| `severity`         | TEXT    | `Severity`                                                                             |
| `subject`, `value` | TEXT, REAL | the object (disk, unit, container) and the value                                    |
| `started_at`, `resolved_at`, `acked_at`, `last_notified_at` | TEXT |                                                    |
| `acked_by`         | INTEGER | FK `user` ON DELETE SET NULL                                                           |
| `suppressed`       | INTEGER | 1: muted by a silence or maintenance                                                   |
| `escalation_step`, `notify_count` | INTEGER |                                                                         |

| table `channel`     | type    | constraints                                                                           |
| ------------------- | ------- | ------------------------------------------------------------------------------------- |
| `id`, `name`        | INTEGER, TEXT | `name` is unique                                                                |
| `kind`              | TEXT    | `ChannelKind`                                                                         |
| `config_enc`        | TEXT    | sealed JSON of the settings                                                           |
| `locale`            | TEXT    | `Locale` of the notification text                                                     |
| `enabled`           | INTEGER |                                                                                       |
| `quiet_hours`       | TEXT    | JSON: `{days, start, end, timezone, bypass_severity}`, empty: no quiet hours          |
| `created_at`, `updated_at` | TEXT |                                                                                    |

| table `escalation_policy`   | type    | constraints                                                             |
| --------------------------- | ------- | ----------------------------------------------------------------------- |
| `id`, `name`                | INTEGER, TEXT | `name` is unique                                                  |
| `steps`                     | TEXT    | JSON: `[{after_seconds, channel_ids}]`, step 0 has `after_seconds` 0    |

| table `silence`   | type    | constraints                                                            |
| ----------------- | ------- | ---------------------------------------------------------------------- |
| `id`              | INTEGER | PK                                                                     |
| `selector`        | TEXT    | JSON: `{rule_ids, server_ids, tags, severities}`                       |
| `starts_at`, `ends_at` | TEXT | the interval is at most 30 days long                                |
| `comment`, `created_by`, `created_at` | TEXT, INTEGER, TEXT |                                       |

| table `notification`   | type    | constraints                                                                  |
| ---------------------- | ------- | ---------------------------------------------------------------------------- |
| `id`, `alert_id`       | INTEGER | PK, FK `alert` ON DELETE CASCADE                                             |
| `channel_id`           | INTEGER | FK `channel` ON DELETE CASCADE                                               |
| `event`                | TEXT    | `firing`, `resolved`, `repeat`, `digest`, `test`                             |
| `status`               | TEXT    | `pending`, `deferred`, `sent`, `failed`                                      |
| `attempts`, `next_attempt_at`, `sent_at`, `error_code` | INTEGER, TEXT, TEXT, TEXT |                                   |

### Docker, Ansible, terminal, service tables

| table `docker_state`   | type    | constraints                                                                       |
| ---------------------- | ------- | --------------------------------------------------------------------------------- |
| `server_id`, `container_id` | INTEGER, TEXT | PK pair, FK `server` ON DELETE CASCADE                                      |
| `name`, `image`        | TEXT    |                                                                                   |
| `state`                | TEXT    | `created`, `running`, `paused`, `restarting`, `exited`, `dead`                    |
| `health`               | TEXT    | empty, `healthy`, `unhealthy`, `starting`                                         |
| `restart_count`, `oom_killed` | INTEGER |                                                                            |
| `updated_at`           | TEXT    |                                                                                   |

| table `ansible_project`   | type    | constraints                                                                    |
| ------------------------- | ------- | ------------------------------------------------------------------------------ |
| `id`, `name`              | INTEGER, TEXT | `name` is unique                                                         |
| `source`                  | TEXT    | `inline` or `git`                                                              |
| `git_url`, `git_ref`      | TEXT    |                                                                                |
| `git_key_enc`, `git_host_fingerprint` | TEXT | the key is sealed; host key fingerprint of the git server                 |
| `vault_password_enc`      | TEXT    |                                                                                |
| `synced_at`, `created_at`, `updated_at` | TEXT |                                                                         |

| table `ansible_file`   | type    | constraints                                                    |
| ---------------------- | ------- | -------------------------------------------------------------- |
| `project_id`, `path`   | INTEGER, TEXT | PK pair, FK `ansible_project` ON DELETE CASCADE          |
| `content`              | TEXT    | for `inline` projects                                          |

| table `terminal_session`   | type    | constraints                                                            |
| -------------------------- | ------- | ---------------------------------------------------------------------- |
| `id`                       | INTEGER | PK                                                                     |
| `user_id`, `server_id`     | INTEGER | FK ON DELETE SET NULL                                                  |
| `user_name`, `server_name` | TEXT    | as of the time of opening                                              |
| `started_at`, `ended_at`   | TEXT    |                                                                        |
| `bytes_in`, `bytes_out`    | INTEGER |                                                                        |
| `recorded`                 | INTEGER | 1: a recording exists                                                  |

| table `terminal_recording`   | type    | constraints                                           |
| ---------------------------- | ------- | ----------------------------------------------------- |
| `session_id`, `seq`          | INTEGER | PK pair, FK `terminal_session` ON DELETE CASCADE      |
| `at_ms`                      | INTEGER | offset from the start                                 |
| `data`                       | TEXT    | output only                                           |

| table `audit_event`   | type    | constraints                                                                                           |
| --------------------- | ------- | ----------------------------------------------------------------------------------------------------- |
| `id`                  | INTEGER | PK                                                                                                    |
| `at`                  | TEXT    |                                                                                                       |
| `actor_type`          | TEXT    | `user`, `token`, `system`, `automation`, `anonymous`                                                  |
| `actor_id`, `actor_name` | INTEGER, TEXT |                                                                                                |
| `action`              | TEXT    | `entity.verb`, for example `server.delete`, `auth.login_failed`                                       |
| `entity_type`, `entity_id` | TEXT, INTEGER |                                                                                              |
| `server_id`           | INTEGER | no FK                                                                                                 |
| `ip`                  | TEXT    |                                                                                                       |
| `result`              | TEXT    | `ok`, `denied`, `error`                                                                               |
| `details`             | TEXT    | JSON without secrets                                                                                  |
| `prev_hash`, `hash`   | TEXT    | SHA-256 chain (slice 3)                                                                               |

| table `setting`   | type | constraints                                                    |
| ----------------- | ---- | -------------------------------------------------------------- |
| `key`             | TEXT | PK, from the list of keys of slice E and the slices            |
| `value`           | TEXT | JSON                                                           |

`meta` (`key`, `value`) stores the schema version, the master key check string and the audit chain anchor.

### Controlled main database upgrade

An existing initialized `main.db` at v1 is upgraded only on controlled service startup with the current master key, and only while holding the exclusive checked private-directory lock. Other initialized v1 or v2 administration, audit verification and offline rekey operations do not change schema versions; local admin may still initialize a truly fresh installation. Both SQLite version markers must agree and the current source catalog must be the exact supported v1 shape. An established master-key check must verify before schema writes; without one only unprotected pre-secrets storage is accepted. A valid legacy unversioned installation uses the separately preserved historical v1 initializer before this v2 step.

The upgrade holds an immediate SQLite writer reservation without modifying a source row. It validates integrity and foreign keys and copies the committed main database, including committed WAL pages, by the SQLite online backup API to a private temporary file anchored to the held directory. The backup must itself have the exact v1 catalog and markers, pass integrity and foreign-key verification, and authenticate the same current key check. Before copying and again immediately before publication, every existing entry at the recovery basename or its `-wal`, `-shm` or `-journal` companion names (including symlinks) is refused; the private temporary snapshot must also be isolated from companions. The verified temporary inode and directory are synchronized, the inode is atomically hard-linked without replacement as `main.db.pre-v2` at mode 0600, and that exact published inode is verified again with an immutable SQLite connection that cannot replay or write a foreign journal. Both private names must still designate the same regular 0600 inode with no companions. The additive table, both main version markers and the exact v2 catalogue/integrity postconditions are committed together in one transaction. The backup identity and companion state are checked immediately before commit and again before success; the private temporary hard link is synchronized and retained until this succeeds, then removed and the directory synchronized again. Offline rekey uses the same recovery-file isolation and retention procedure. Metrics keeps its v1 schema and stored rows. Fresh main databases initialize directly at v2. A coherent current v2 reopen validates the candidate table and creates no new migration backup. A current v2 main-only backup is also a supported restore input because metrics are optional. Only controlled service startup under the exclusive checked lock, with the exact current main catalog and markers, valid integrity/foreign keys and a verified established master key, may initialize a new empty v1 metrics database if its entire SQLite file family is absent. The exact empty schema and both version markers are constructed and checked in private SQLite memory, serialized through a held randomized 0600 staging file, put in WAL mode through a verified native connection, then closed, checked as a standalone image and synchronized before atomic no-replace publication. The published inode and companion absence are verified before the first operational connection, and the staging link is retained through the final startup identity checks. That connection and its reconnects use a no-follow held descriptor and verify the actual native SQLite pathname and inode; there is no DDL or redundant WAL initialization at a newly resolved canonical pathname. Identity changes fail closed without modifying unrelated files. Runtime WAL/SHM are allowed only as ordinary private companions of the guarded file; the supported private-directory lock and ownership boundary still applies. This never changes the main schema or publishes over unknown companions. The main-only restore path never replaces an existing metrics basename; unversioned or unsupported metrics version markers remain rejected, and existing metrics follow the normal startup checks. Administrative or rekey operations never create missing metrics. A v1 main-only snapshot must instead first be restored with the compatible v1 release (which can initialize omitted metrics); the v1 to v2 upgrade still requires the existing valid v1 metrics database and preserves it.

If migration cannot commit, no success is reported. Only a confirmed rollback may discard the two links created by that attempt, and only while both still match the owned inode with no companions. An ambiguous commit preserves the recovery copy and reports its location. If the published basename is replaced or acquires a companion, the operation refuses success and the verified private staging alias is retained and reported when it remains isolated; no foreign entry or companion is removed or overwritten. A still-v1 source with an existing recovery basename or companion refuses automatic retry until the owner inspects it. There is no automatic downgrade. A previous v1 binary refuses main v2 before serving, local administration or rekey. To recover, stop every process using the data directory, retain the newer database and any WAL/SHM files in a separate private copy, verify the reported standalone recovery inode in a separate clean directory, without any unrelated WAL, SHM or journal, with the original master key and old binary, and restore only through an explicitly approved controlled rollback. Restoring an older snapshot after new writes would discard those later changes; preserve them rather than silently overwrite. The historical schema test remains v1; current startup, migration, rekey and isolated restoration are separately verified.

Tables of `metrics.db`:

| table             | fields                                                                                       |
| ----------------- | -------------------------------------------------------------------------------------------- |
| `metric_def`      | `id` PK, `name` (series name with labels in canonical form) unique, `is_core` (derived core indicator) |
| `sample_raw`      | `server_id`, `metric_id`, `ts` (UTC seconds), `value` REAL; PK (`server_id`, `metric_id`, `ts`) |
| `sample_5m`       | `server_id`, `metric_id`, `ts` (start of the 5-minute window), `avg`, `min`, `max` REAL      |
| `snapshot`        | `server_id` PK, `scraped_at`, `body` (the last full parse as compressed JSON)                |

`setting` settings (key, default, bounds):

| key                               | default      | bounds          |
| --------------------------------- | ------------ | --------------- |
| `retention.jobs_days`             | 90           | 1-3650          |
| `retention.job_output_days`       | 30           | 1-3650          |
| `retention.audit_days`            | 365          | 30-3650         |
| `retention.alerts_days`           | 180          | 1-3650          |
| `retention.metrics_raw_hours`     | 48           | 6-720           |
| `retention.metrics_rollup_days`   | 30           | 1-730           |
| `retention.metrics_other_days`    | 7            | 1-365           |
| `monitor.max_db_gib`              | 10           | 1-500           |
| `ssh.jump_enabled`                | false        | bool            |
| `ssh.deny_cidrs`                  | `169.254.169.254/32,0.0.0.0/32` | list of CIDRs |
| `retention.terminal_rec_days`     | 30           | 1-365           |
| `session.idle_minutes`            | 60           | 5-1440          |
| `session.absolute_hours`          | 12           | 1-168           |
| `auth.require_2fa`                | true         | bool            |
| `auth.local_login_enabled`        | true         | bool            |
| `permissions.operator_terminal`   | true         | bool            |
| `permissions.operator_adhoc`      | true         | bool            |
| `terminal.recording`              | false        | bool            |
| `terminal.idle_minutes`           | 30           | 1-480           |
| `monitor.scrape_interval_seconds` | 60           | 15-600          |
| `monitor.checks_interval_minutes` | 15           | 5-1440          |
| `ssh.key_rotation_days`           | 90           | 0 or 7-730      |
| `ansible.sandbox_max_runs`        | 2            | 1-10            |
| `automation.enabled`              | true         | bool            |
| `oidc`                            | empty        | JSON of settings, secret sealed |

---

## 5. Data access API (frozen after slice 0A)

The only layer of access to storage is the `internal/store` package. The rest of the code knows nothing about SQL. Rules for any function:

- Reading by id returns `(T, bool, error)`: `false` if the entity does not exist, without an error.
- `Update*` and `Delete*` of a nonexistent entity return `false` and create nothing.
- Time comes in and goes out as `time.Time` in UTC; in storage it is an ISO 8601 string with `Z` (the mapper).
- Metacharacters in values (`'`, `;`, `%`, `_`, `\`) are stored and searched literally: all queries are parameterized, `LIKE` is escaped.
- Multi-step changes run in one transaction (`Tx`).
- Secrets are sealed and unsealed in `internal/secrets` before and after the storage call: storage works only with `*_enc` strings.

```go
func Open(dataDir string) (*Store, error)      // main.db and metrics.db, migrations, schema version check
func (s *Store) Close() error
func (s *Store) Tx(ctx context.Context, fn func(*Tx) error) error
func (s *Store) Backup(ctx context.Context, dst string, withMetrics bool) error
func (s *Store) SchemaVersion() int
```

For every entity from section 4 a CRUD set applies: `Create<E>(ctx, New<E>) (<E>, error)`, `Get<E>(ctx, id) (<E>, bool, error)`, `List<E>(ctx, <E>Filter, Page) ([]<E>, int, error)`, `Update<E>(ctx, id, <E>Patch) (<E>, bool, error)`, `Delete<E>(ctx, id) (bool, error)`. The filter and the patch consist of optional fields (`*T`). `Page{Limit, Offset}`, limit from 1 to 200. The table says which entities have full CRUD and which differ:

| entity                                      | CRUD                         | additional functions                                                                                                                                                                    |
| ------------------------------------------- | ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `user`                                      | full                         | `GetUserByUsername`, `GetUserByOIDC(issuer, sub)`, `CountActiveAdmins`, `RegisterLoginFailure`, `ResetLoginFailures`, `SetTOTPStep(userID, step) (bool, error)` (atomic: accept the step only if it is greater than the previous one) |
| `recovery_code`                             | `Create`, `Delete` by user   | `ReplaceRecoveryCodes(userID, []string)`, `ConsumeRecoveryCode(userID, hmac) (bool, error)`                                                                                            |
| `session`                                   | `Create`, `Get`, `Delete`    | `TouchSession`, `DeleteSessionsByUser(userID, exceptID)`, `PurgeExpiredSessions(now)`                                                                                                  |
| `api_token`                                 | `Create`, `Get`, `List`, `Delete` | `GetTokenByHash`, `RevokeToken`, `TouchTokenLastUsed` (at most once a minute)                                                                                                     |
| `login_attempt`                             | none                         | `BumpLoginAttempt(ip, now) (count int, error)`, `PurgeLoginAttempts(before)`                                                                                                           |
| `server_group`, `server`, `server_tag`      | full (tags via `SetServerTags`) | `GetServerByName`, `SetServerStatus(id, status, errCode, now)`, `ListServerIDs(ServerSelector)`, `ListJumpDependents(serverID)`, `ListTags()`                                     |
| `server_credential`                         | `Get`, `Put`, `Delete`       | `PutCredentialRotation(serverID, newPub, newEnc, prevPub)`, `FinishCredentialRotation(serverID)`                                                                                       |
| `host_check`                                | `Put`, `List` by server      |                                                                                                                                                                                         |
| `metric_policy`                             | full                         | `ListEffectivePolicies(serverID, groupID)` (by scope specificity and `position`), `SeedBuiltinMetricPolicies()` (idempotent)                                                            |
| `template`                                  | full                         | `GetTemplateBySlug`, `SyncBuiltinTemplates([]TemplateSpec)` (idempotent)                                                                                                               |
| `variable`                                  | full                         | `ResolveVariables(serverID, groupID) ([]VarValue, error)` (priority: server, group, global)                                                                                            |
| `job`, `job_run`, `job_output`              | `Create`, `Get`, `List`, limited `Update` | `CreateJobWithRuns(NewJob, []NewRun, idemKey) (Job, bool, error)` (`bool` = a new one was created), `TransitionRun(runID, from, to RunStatus, fields) (bool, error)` (conditional transition), `ClaimQueuedRuns(limit) ([]JobRun, error)`, `AppendOutput(runID, stream, data)`, `ListRunOutput(runID, afterSeq, limit)`, `PurgeJobs(before)`, `PurgeJobOutput(before)`, `RecoverRunningRuns() ([]JobRun, error)` |
| `schedule`, `workflow`, `workflow_run`, `automation_rule` | full           | `ListDueSchedules(now)`, `AdvanceSchedule(id, expectedNext, nextRun, lastRun) (bool, error)`, `MarkEventSeen(eventID, ruleID) (bool, error)`, `BumpRuleFailures(id, ok bool) (int, error)` |
| `alert_rule`, `channel`, `escalation_policy`, `silence` | full             | `ListActiveSilences(now)`                                                                                                                                                              |
| `alert`                                     | `Create`, `Get`, `List`, `Update` | `GetOpenAlertByFingerprint`, `ResolveAlert(id, now)`, `AckAlert(id, userID, now)`, `PurgeAlerts(before)`                                                                         |
| `notification`                              | `Create`, `Get`, `List`, `Update` | `ClaimDueNotifications(now, limit)`, `PurgeNotifications(before)`                                                                                                                 |
| `docker_state`                              | none                         | `ReplaceDockerState(serverID, []DockerContainer)`, `ListDockerState(serverID)`                                                                                                         |
| `ansible_project`, `ansible_file`           | full                         | `PutAnsibleFile`, `DeleteAnsibleFile`, `ListAnsibleFiles(projectID)`                                                                                                                   |
| `terminal_session`, `terminal_recording`    | `Create`, `Get`, `List`, `Update` | `AppendRecording(sessionID, atMs, data)`, `PurgeRecordings(before)`                                                                                                                  |
| `audit_event`                               | only `Append`, `List`        | `AppendAudit(AuditInput) (AuditEvent, error)` (computes the hash in the transaction), `VerifyAuditChain(from, to) (okThrough int64, bad int64, error)`, `PruneAudit(before) error` (writes the anchor to `meta`) |
| `setting`                                   | `Get`, `Put`                 | `GetSettings() (Settings, error)`                                                                                                                                                      |
| metrics (`metrics.db`)                      | none                         | `PutSamples([]Sample)`, `QuerySeries(serverID, metric, from, to, step)`, `PutSnapshot`, `GetSnapshot`, `Rollup(before)`, `PurgeSamples(rawBefore, rollupBefore, otherBefore)`, `TrimToBudget(maxBytes) (removedRows int64, error)`, `DBSize() (int64, error)`, `ListMetricDefs` |

---

## 6. Interface

### Themes, styling, responsiveness

- Two themes and a "follow the system" mode: colors are CSS variables on `:root`, the theme is set by the `data-theme` attribute. The default dark theme matches the spirit of the example from the brief: a dark background, a single accent color, status dots.
- Responsiveness is complete: from 320 px. Tables below 640 px wide turn into cards. The server side menu (Overview, Metrics, Terminal, Docker, Protection, Network, Tests, Maintenance, Logs) becomes a dropdown on a narrow screen.
- The UI font is the system one, with a monospace stack for the terminal, logs and editors (with Cyrillic support).
- Times are shown in the user's time zone; the hover tooltip gives UTC.

### Signal Desk design system

Adopted design baseline for the self-hosted web panel, not the CLI. This contract supplements the accessibility, localization and security requirements in sections 17–19. It defines presentation, not the availability of future screens, controls or data.

#### The decision

Build a quiet, compact operator's console. A user should be able to answer three questions without hunting: **what am I looking at, what state is it in, and what can I safely do next?** A narrow instrument strip, left-aligned text, tabular readings and clearly separated action areas do the work. The signature is a small **Signal Desk notch**: two offset horizontal slots forming a stepped S next to the Servox wordmark. Use the same visual rhythm for the short active-section indicator, not as background decoration.

Use a blue-slate chassis and one ice-blue action accent. Green, amber and red describe states; they are not competing brand colors. No neon glow, glass, ornamental gradients, fake charts, dashboard filler, marketing hero or third-party fonts. The console must remain legible on a small incident-response laptop and on a phone.

#### Tokens

Use semantic CSS custom properties, with literal color definitions only in the theme layer. Default dark, explicit light, or follow system using `data-theme`; the system mode must use the same maps as the explicit modes. Do not fetch a theme over the network.

| CSS token | Dark | Light | Role |
|---|---|---|---|
| `--page` | `#111C24` | `#EFF4F5` | Application canvas |
| `--surface` | `#182934` | `#FFFFFF` | Header, fields, panels |
| `--raised` | `#203541` | `#E6EFF2` | Selected row or secondary plane |
| `--fg` | `#ECF3F4` | `#112E3B` | Main text |
| `--muted` | `#ABC0CA` | `#45616D` | Supporting text, chart axes |
| `--border` | `#344B55` | `#C2D3DA` | Decorative dividers only |
| `--control-border` | `#79939F` | `#597782` | Input and interactive outlines |
| `--accent` | `#81CEE1` | `#006581` | Primary action, links, current navigation |
| `--ink` | `#10303D` | `#FFFFFF` | Text on accent |
| `--focus` | `#A5E4F0` | `#065A75` | External keyboard focus ring |
| `--good` | `#93D9AB` | `#216345` | Healthy or successful |
| `--warn` | `#F6C779` | `#795007` | Needs attention |
| `--bad` | `#FFACA6` | `#A3272E` | Error or destructive action |
| `--danger-ink` | `#301419` | `#FFFFFF` | Text on danger |

The three base surfaces are canvas, surface and raised. Calculated minimum WCAG contrast across those surfaces and both themes: main text **11.35:1**, supporting text **5.65:1**, accent text **5.66:1**, control borders **3.94:1**, focus **6.60:1**. Primary button text on its fill is at least **6.61:1**. These are palette checks, not a claim that every rendered state passes; test overlays, disabled states, charts and adjacent boundaries separately. A decorative divider must never be the only indication that a control exists.

Reserve `--chart-0..3` for actual data series. Dark: `#81CEE1`, `#C9B4F1`, `#F6C779`, `#A5BEFA`; light: `#006581`, `#704C9C`, `#795007`, `#395CA5`. Derive subdued area fills independently for both themes. Label or directly distinguish series, with a text summary and togglable legend. Do not treat a position in this sequence as a warning or severity.

#### Type and geometry

- Use local system UI fonts with Latin and Cyrillic coverage. Use the local monospace stack only for terminals, logs, code, literal identifiers and recovery codes. No third-party requests. Use tabular numerals for comparable readings and timestamps; do not make every small label monospace.
- Text scale in CSS pixels at the default font size: page title 28/34 (up to 36/42 on wide screens), section heading 20/26, body and form text 16/24, labels and table cells 14/20. Section titles use sentence case; reserve weights 600–700 for hierarchy or a selected item.
- Spacing steps: 4, 8, 12, 16, 24, 32, 48. Controls: 6px corner; groups: 10px; status dots: circular. Flat surfaces with one divider or one boundary per region, not nested piles of cards. Shadow only where an overlay needs separation.
- At wide sizes align header and content to the same grid, max 80rem; keep the auth task at 26–28rem and long copy under 72 characters per line. Use 16px outer gutters on small screens, increasing to 32px. Row height about 40px on desktop; 44px interactive targets on touch where practical, never below the product's 24×24 CSS px minimum. Wrapping must increase row height.

#### Patterns by task

| Task | Composition and behavior |
|---|---|
| Public overview | The brand, current section and theme control form a compact top bar. Show a real panel health result and a “check again” action in a single status strip. A checking state is neutral, not green. Do not expose protected fleet or account data or invent online hosts. Keep the existing guest sign-in and authenticated navigation behavior. |
| Sign-in / setup / second factor | One left-aligned task column. Title, short instruction, visible labels above fields, field-local errors, one primary submit. Keep password visibility available and named. In setup, QR, manual key and code entry follow reading order. Never render a real secret in a screenshot, example, toast or status message. |
| Recovery | Explain that recovery codes are shown once; retain keyboard-selectable text and the explicit acknowledgement. No automatic clipboard access, auto-copy, masked-until-hover content or decorative QR treatment. |
| Profile | Read from identity and preferences to security to sessions. Group related controls; only one primary action per form. Render sessions as aligned rows, mark the current one in words, keep revoke actions distinct from ordinary navigation. |
| Users | Make the list and the selected record the working surface; keep creation available and group destructive operations separately. Show role and state in text. On wide screens a list + detail layout is appropriate; on narrow screens detail follows the selection control in reading order. Never display actions a role is not permitted to use. |
| Future fleet and operations | Introduce only when the corresponding slices ship. Group real health, alerts and jobs in shared-alignment rows. A real problem outranks a decorative metric. Keep timestamps locally formatted with UTC available on focus/hover; actual metric values, units and textual state must remain visible alongside charts. No mock activity or inferred host health. |

Below **640px**, data tables become labeled record cards, not a shrunken desktop table. At **320px**, page chrome fits without horizontal scrolling; only a terminal or intrinsically wide data region may scroll inside its own labeled container. As server navigation grows, use the narrow-screen dropdown required by §6. Keep the tab sequence identical to the visual reading order; never use CSS order to move focusable controls past one another.

#### Interaction and accessibility

- Reuse the frozen Svelte primitives in `web/src/lib/ui`. No new component library, design-system dependency, icon pack, external stylesheet or relaxed CSP. Keep the decorative brand mark hidden from assistive technology; the wordmark is text.
- An active navigation item has a short indicator **and** `aria-current`. A status combines a dot/shape with localized text. A destructive button names the action; retain the product's confirmation and step-up requirements. Use borders, text and structure as well as color.
- Visible focus: 3px outline, 3px offset, room on all sides. Retain the skip link, native form labels and errors bound to their actual inputs, the single meaningful page heading, modal focus return and terminal escape path. In forced-colors mode use system focus colors rather than hiding the indicator.
- Four states for each real data region: loading with reserved space, empty with a relevant next action, failure with a local retry, success with polite feedback. Only genuinely critical alerts interrupt. Announcements must not include credentials. Motion is brief feedback to input (about 120–180ms); remove decorative transitions for reduced motion. No perpetual LED pulse.
- Respect locale and theme selection. Every visible string comes from the typed dictionary, including empty states and labels. Do not truncate meaningful Russian labels, long account names or recovery strings; wrap where possible. Do not add English product labels ahead of the translation slice.

#### Adoption and verification

1. Put theme tokens in `web/src/style.css` / `web/src/primitives.css`; keep the existing token names consumed by uPlot and xterm. Style `AppShell.svelte`, buttons, fields, tables, dialogs, badges and status dots with the shared tokens.
2. Apply layout classes to `web/src/routes/Panel.svelte`, `AuthForm.svelte`, `RecoverySheet.svelte`, `profile/Profile.svelte` and `users/Users.svelte`. Preserve the existing requests, role checks and session behavior; this is not an authentication rewrite.
3. In the project's Playwright/axe jobs, verify dark, light and system mode; widths 320, 768 and 1440; 200% zoom/reflow; keyboard-only setup/login → 2FA → profile → users, visible focus, ordinary and destructive actions, error/retry and disabled states. At 320px there must be no page overflow. At the 639/640 boundary verify labeled cards switch to a real table. Check terminal/command surfaces only against the existing local fixtures. Capture representative screenshots from synthetic data, not from an operator's preview. Do not publish screenshots that can contain an enrollment QR, recovery or setup key, real user name or session address; render sensitive regions as placeholders or omit those frames.
4. An automated contrast/axe pass is not equivalent to a screen-reader review. Record any unverified manual checks rather than claiming conformance.

##### Design provenance

This is an original Servox decision, not a downloaded theme. [UI/UX Pro Max's design workflow](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill/blob/main/.claude/skills/ui-ux-pro-max/SKILL.md) prioritizes accessible interaction. Its [operational dashboard style records](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill/blob/main/src/ui-ux-pro-max/data/styles.csv) and [product reasoning dataset](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill/blob/main/src/ui-ux-pro-max/data/ui-reasoning.csv) informed the compact layout, data hierarchy and labeled live states. Servox deliberately keeps the specification's system fonts, restrained motion, dark default, text equivalents and mobile rules instead of copying a stock palette or visual effect. No external skill code or design assets are required at runtime.

### Screens

| SPA path                        | screen                                                                                                                                                 | role for viewing   |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------ |
| `/setup`                        | first run: the token from the log, creation of the first administrator                                                                                 | nobody (before login) |
| `/login`, `/login/totp`         | login, entering a 2FA code or a recovery code, 2FA setup                                                                                                | nobody (before login) |
| `/`                             | fleet overview: status counters, active alerts, top by CPU/RAM/disk, jobs, key rotation                                                                | viewer             |
| `/servers`                      | server list with the filters "All sections", "All countries", search by name or address, multi-select, bulk actions                                    | viewer             |
| `/servers/new`                  | add wizard: address, access (password or key), bastion (if enabled), fingerprint check, key issuance                                                   | admin              |
| `/servers/:id`                  | server card with tabs: Overview, Metrics, Terminal, Docker, Protection, Network, Tests, Maintenance, Logs                                              | viewer             |
| `/run`                          | "SSH terminal" as in the example: tabs Terminal, Run (choose servers, template or own script, rollout options), History, Snippets                      | viewer, actions by role |
| `/jobs`, `/jobs/:id`            | job list and details: server breakdown, streaming output, retry, cancel, continue after the canary                                                     | viewer             |
| `/templates`, `/variables`      | templates (built-in and custom), variables by scope                                                                                                     | viewer, editing admin |
| `/schedules`, `/automation`, `/workflows` | schedules with a preview of upcoming runs, "event, action" rules, chains                                                                      | viewer, editing admin |
| `/alerts`                       | tabs: Active, History, Rules, Channels, Escalations, Silences                                                                                          | viewer, editing by role |
| `/ansible`                      | projects, files, running                                                                                                                               | viewer, running admin |
| `/audit`                        | audit log, chain verification                                                                                                                           | admin              |
| `/users`, `/settings`           | users, roles, SSO, data retention, policies, metric retention policies, bastions                                                                        | admin              |
| `/profile`                      | password, 2FA, recovery codes, sessions, tokens, language, theme, time zone                                                                             | any logged-in user |

States of every screen: loading (skeletons), empty (a clear first step), error (the error code in the UI language with a retry button), success (a toast notification). Live updates arrive over SSE (section 7); on a disconnect the screen reconnects and re-reads the state.

### UI primitives (frozen list)

Only these elements; do not add hand-rolled ones. Directory `web/src/lib/ui/`.

| primitive        | purpose and parameters                                                                                                      |
| ---------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `AppShell`       | header (name, server search, theme and language switch, user menu), navigation with `aria-current`, content area            |
| `Button`         | `variant`: `primary`, `secondary`, `danger`; `loading`, `disabled`; the text always names the action                        |
| `FormField`      | label, hint, error text, link to the field via `aria-describedby` and `aria-invalid`                                        |
| `Input`, `PasswordInput`, `Textarea`, `Select`, `MultiSelect`, `Switch`, `Checkbox`, `RadioGroup` | input fields inside `FormField`                                |
| `DurationInput`, `CronInput`, `TimeRange` | duration input, cron with a preview, time range picker                                                             |
| `Tabs`           | tabs with keyboard navigation                                                                                               |
| `Table`          | sorting, row selection, pagination, turning into cards on a narrow screen, empty state                                      |
| `Pagination`, `Toolbar`, `Card`, `Stat`, `Progress` | structural blocks                                                                                        |
| `Badge`, `StatusDot` | the status always comes with text, not only color                                                                       |
| `Modal`, `ConfirmDialog` | focus trap; `ConfirmDialog` with entry of a confirmation phrase for dangerous actions                               |
| `Toast`, `Hint`  | notifications (`aria-live`), a tooltip on focus and hover                                                                   |
| `EmptyState`, `Skeleton` | empty state and loading placeholder                                                                                 |
| `CodeEditor`     | CodeMirror 6, shell and YAML modes, read-only by flag                                                                       |
| `LogViewer`      | virtualized output with auto-scroll, search, wrapping, stdout/stderr filter                                                 |
| `Terminal`       | xterm.js with `fit`, a key bar on mobile (Esc, Ctrl, Tab, arrows, `|`), a screen reader mode, reconnection                  |
| `Chart`, `Sparkline` | uPlot: line and area, legend with toggling, colors from theme variables                                                 |

Requirements for all primitives (section 19):

- An input field is linked to its label; on an error it gets an error flag and a link to the error text.
- A button is a native element. Danger is not conveyed by color alone: the text names the action.
- A card link is a single link without nested interactive elements.
- Interactive elements have a visible focus; the hit area is at least 24 by 24 CSS pixels.
- Primitives receive texts as parameters. They have no strings of their own.
- There is no separate showcase screen for primitives. An element that is not used by any slice is not written.

### Binary CLI

`servox <command>`. Human-readable output goes to stdout, errors to stderr, the `--json` flag where there is data, exit code 0 on success, 1 on any error, 2 on invalid flags. `NO_COLOR` disables color.

| command                                    | input                                 | output                                                       | error and exit codes                                                      |
| ------------------------------------------ | ------------------------------------- | ------------------------------------------------------------ | ------------------------------------------------------------------------- |
| `serve`                                    | environment variables of section 2    | log; on first start the setup token (section 18)             | 1: invalid configuration, port in use, missing or wrong master key        |
| `keygen --out <path>`                      | path                                  | creates a 0600 file, prints the key fingerprint              | 1: the file exists or no permission                                       |
| `rekey --new-key-file <path>`              | path to the new key                   | re-encrypts all secrets in a transaction with a backup       | 1: wrong old key, failure                                                 |
| `admin create\|reset-password\|unlock\|disable-2fa\|enable-local-login <username>` | name | changes the user, writes audit                         | 1: user not found                                                         |
| `admin mfa-enrollment optional\|required` | owner of initialized private storage and matching master key | applies and audits the enrollment policy without printing credentials | 1: unavailable storage, key, administrator or audit; 2: invalid mode |
| `backup --out <path> [--keep N] [--with-metrics]` | path                           | a consistent copy with an integrity check                    | 1: exists, empty, corrupted                                               |
| `audit verify`                             |                                       | number of verified records, the first broken one             | 1: the chain is broken                                                    |
| `healthcheck`                              | address from `SERVOX_LISTEN`          | 0 if `/readyz` answers 200 (for the image `HEALTHCHECK`)     | 1: not ready                                                              |
| `version [--json]`                         |                                       | version, schema version, Go version                          | 0                                                                         |

---

## 7. Entry points (routes, commands)

Common prefix `/api/v1`. Format JSON, encoding UTF-8. Error response: `{"error": {"code": "<code from section 8>", "field": "<field or empty>"}, "request_id": "<id>"}`. The UI builds human-readable messages from the key `error.<code>`. The "role" column is the minimum role, `—` means no login.

| method and path                                                 | what it does                                                                | role       |
| --------------------------------------------------------------- | --------------------------------------------------------------------------- | ---------- |
| `GET /healthz`, `GET /readyz`                                   | liveness, readiness                                                         | —          |
| `GET /version`, `GET /metrics`                                  | version; panel metrics (`Bearer` token only)                                | viewer     |
| `GET /setup/status`, `POST /setup`                              | whether setup is needed; create the first admin by token (only while there are no users) | —   |
| `POST /auth/login`, `POST /auth/totp`, `POST /auth/logout`      | login, second step, logout                                                  | —, —, viewer |
| `GET /auth/me`, `POST /auth/step-up`                            | current user and policies; re-confirmation (password and code)              | viewer     |
| `GET /auth/oidc/start`, `GET /auth/oidc/callback`               | start and completion of OIDC login (GET with a side effect out of necessity, protected by `state`, PKCE and `nonce`) | — |
| `PATCH /me`, `PUT /me/password`                                 | language, theme, time zone, name; password change                           | viewer     |
| `POST /me/totp/setup`, `POST /me/totp/enable`, `POST /me/totp/disable`, `POST /me/recovery-codes` | 2FA setup, recovery codes                          | viewer     |
| `GET /me/sessions`, `DELETE /me/sessions/{id}`                  | own sessions                                                                | viewer     |
| `GET /tokens`, `POST /tokens`, `DELETE /tokens/{id}`            | own tokens (an administrator sees others')                                  | viewer     |
| `GET /users`, `POST /users`, `GET\|PATCH\|DELETE /users/{id}`, `POST /users/{id}/unlock`, `POST /users/{id}/reset-password`, `POST /users/{id}/totp-reset` | users | admin |
| `GET /groups`, `POST /groups`, `PATCH\|DELETE /groups/{id}`, `GET /tags` | sections and tags                                                           | viewer, editing admin |
| `GET /servers`, `GET /servers/{id}`                             | list with the filters `group_id`, `country`, `tag`, `status`, `q`, `page`   | viewer     |
| `POST /servers/hostkey-scan`                                    | get host key fingerprints without logging in                                | admin      |
| `POST /servers`, `PATCH\|DELETE /servers/{id}`                  | create a draft, edit fields (including `jump_server_id`), delete (modes `cleanup` and `forget`) | admin |
| `POST /servers/{id}/bootstrap`                                  | issue a key and prepare the server (one-time password or key in the body)   | admin      |
| `POST /servers/{id}/hostkey/accept`, `POST /servers/{id}/rotate-key`, `POST /servers/{id}/check` | accept a new fingerprint, rotation, connectivity check | admin, admin, operator |
| `POST /servers/{id}/facts/inspect` | one-time, independently approved read-only OS facts observation on a pinned literal endpoint | admin + step-up |
| `PUT /servers/{id}/maintenance`                                 | maintenance window (`until` or `null`)                                      | operator   |
| `PUT /servers/maintenance`                                      | atomic local bulk maintenance (1–20 reviewed cards)                         | operator   |
| `GET /templates`, `GET /templates/{id}`                         | templates                                                                   | viewer     |
| `POST /templates`, `PATCH\|DELETE /templates/{id}`, `POST /templates/{id}/copy` | custom templates                                              | admin      |
| `GET /variables`, `POST /variables`, `PATCH\|DELETE /variables/{id}` | variables (secret values are not returned)                              | viewer, editing admin |
| `POST /jobs`                                                    | create a job; the `Idempotency-Key` header is required                      | operator (per template) |
| `GET /jobs`, `GET /jobs/{id}`, `GET /jobs/{id}/runs`            | list, details, runs by server                                               | viewer     |
| `POST /jobs/{id}/cancel`, `POST /jobs/{id}/continue`            | cancel, continue after the canary                                           | operator   |
| `POST /runs/{id}/retry`, `GET /runs/{id}/output`                | retry a run, paginated output (`after_seq`, `limit`)                        | operator, viewer |
| `GET /servers/{id}/terminal`                                    | terminal WebSocket                                                          | operator   |
| `GET /terminal-sessions`, `GET /terminal-sessions/{id}/recording` | sessions and recording                                                    | admin      |
| `GET /fleet/summary`                                            | fleet summary in a single response                                          | viewer     |
| `GET /servers/{id}/metrics/snapshot`, `GET /servers/{id}/metrics/query`, `GET /metrics/catalog` | latest snapshot, series (`metric`, `from`, `to`, `step`), catalog | viewer |
| `GET /metric-policies`, `POST /metric-policies`, `PATCH\|DELETE /metric-policies/{id}`, `POST /metric-policies/preview` | metric retention policies, volume preview | viewer, editing admin |
| `GET /alert-rules`, `POST /alert-rules`, `PATCH\|DELETE /alert-rules/{id}` | rules                                                             | viewer, editing admin |
| `GET /alerts`, `GET /alerts/{id}`, `POST /alerts/{id}/ack`      | alerts, acknowledgement                                                     | viewer, operator |
| `GET /silences`, `POST /silences`, `DELETE /silences/{id}`      | silences                                                                    | viewer, operator |
| `GET /channels`, `POST /channels`, `PATCH\|DELETE /channels/{id}`, `POST /channels/{id}/test` | notification channels                                 | admin      |
| `GET /escalation-policies`, `POST /escalation-policies`, `PATCH\|DELETE /escalation-policies/{id}` | escalation policies                        | admin      |
| `GET /servers/{id}/docker/containers`, `.../containers/{cid}`, `.../containers/{cid}/logs`, `.../compose`, `.../images`, `.../volumes`, `.../networks`, `.../df` | Docker reading (logs over SSE) | viewer |
| `GET /ansible/projects`, `POST /ansible/projects`, `GET\|PATCH\|DELETE /ansible/projects/{id}` | Ansible projects                                     | viewer, editing admin |
| `GET\|PUT\|DELETE /ansible/projects/{id}/files/{path}`, `POST /ansible/projects/{id}/sync` | project files, sync from git                     | viewer, editing admin |
| `GET /schedules`, `POST /schedules`, `PATCH\|DELETE /schedules/{id}`, `POST /schedules/{id}/run-now` | schedules                                           | viewer, editing admin |
| `GET /workflows`, `POST /workflows`, `PATCH\|DELETE /workflows/{id}`, `GET /workflow-runs`, `POST /workflow-runs/{id}/cancel` | chains    | viewer, editing admin |
| `GET /automation-rules`, `POST /automation-rules`, `PATCH\|DELETE /automation-rules/{id}` | automation rules                                      | viewer, editing admin |
| `GET /audit`, `GET /audit/verify`                               | log, chain verification                                                     | admin      |
| `GET /settings`, `PATCH /settings`, `GET\|PUT /settings/oidc`   | settings and SSO                                                            | admin      |
| `GET /events`                                                   | SSE: `server_status`, `alert`, `job`, `run` with `Last-Event-ID`            | viewer     |

Docker operations, `node_exporter` installation and running Ansible are jobs: `POST /jobs` with `kind` `docker_op`, `builtin_op`, `ansible`.

Rules that apply in any project:

- Mutating operations are not performed by safe methods (GET, HEAD). There is one exception: `GET /auth/oidc/callback`, protected by `state`.
- An action accepts the target state (`disabled: true`) rather than toggling. Resending gives the same result. Job creation is protected by `Idempotency-Key`.
- Validation error: a 400 response with an error code from section 8. A nonexistent entity and an unparseable id: 404, not 500. No permission: 403 with the code `forbidden`. Not logged in: 401 with the code `unauthenticated`. State conflict and a replay with a different body: 409. Body too large: 413. Rate limit: 429 with `Retry-After`.
- A boolean query parameter is true only for the exact value `1`. Any other value or absence is false. In a JSON body booleans are only `true` and `false`, anything else: 400.
- Query parameters are read as "first value when repeated".
- Values from a whitelist (role, theme, language, status, kind, mode) are checked on input. An invalid value: 400 with no side effects.
- The JSON body is parsed strictly: unknown fields give 400 `invalid_json`.
- Every mutating session request carries the header `X-Servox-Request: 1` (section 18). Requests with a `Bearer` token do not need it.
- The return address after login (`next`) goes through `safeRedirect` (section 18).
- Lists: the sort order is fixed in the slice, `limit` from 1 to 200 (50 by default), the response is `{items, total}`.

### Choose whether enrollment is required

After initial setup, an operator running as the service account can use the installation's existing `SERVOX_DATA_DIR` and master-key credential to change enrollment locally. For example, with the same environment as the service:

```sh
servox admin mfa-enrollment optional
```

Sign in again. An unenrolled local user may now browse the panel with their password and existing role. To opt in, open the profile and select the two-factor enrollment action. A user who has already enrolled still needs their authenticator or a recovery code. Forced password changes and step-up requirements for sensitive operations do not change; an unenrolled local user must first enroll to perform those operations. OIDC continues to follow the configured identity-provider trust policy.

Run `servox admin mfa-enrollment required` to restore mandatory enrollment, the default for a fresh installation. The existing security settings page is an alternative for an administrator with recent step-up. A real change in either direction revokes all interactive sessions and pending local and OIDC sign-ins in the same transaction as the policy and its audit event. A repeat of the current selection does not sign anyone out. Neither command resets a password, enrolled factor, recovery code, API token, or lockout. The CLI writes a system/CLI audit event naming the requested mode. No service restart or direct database changes are needed.

### Audit, API tokens, and single sign-on

#### Audit a change

Administrators can open **Журнал аудита** and filter events by action, actor, server, result, or UTC interval. The newest event appears first. A synchronized role change records the affected account ID and its old and new panel roles. Account-targeting CLI entries identify the user by ID and the actor as CLI. The API under `/api/v1` offers the same read-only views: `GET /audit` accepts `limit` (1–200), `offset`, `action`, `actor`, `server`, `result`, `from`, and `to`; times use RFC 3339. `GET /audit/verify` reports `ok`, `ok_through`, and `first_broken`. A zero first-broken value means no broken event was found.

On the Servox machine, run `servox audit verify` against the existing private data directory. It opens the existing main database read-only; it does not initialize storage, migrate a schema, or recreate a missing metrics database. If verification reports an event number, preserve the current files and investigate before restoring from a known-good backup. Retention uses `retention.audit_days` (30–3650, default 365) and records a checkpoint for the verified, expired prefix. The chain is a local integrity check, not an external attestation.

A successful change and its audit event commit together. Failed requests and denied access are recorded separately. Audit records store fixed metadata, never request bodies, authentication codes, provider tokens, or the value of an API credential.

#### Issue a token

Open **Токены API** in an enrolled account. Choose a name and a role no higher than your current role. An operator or administrator token also requires recent reauthentication. The default expiry is 90 days; a token cannot last more than 365 days. Limit it to specific CIDR ranges if possible.

Copy the full value from the creation receipt directly to the intended secret store. Servox can show the short prefix and metadata later, but not the full token. Send it only in the HTTP `Authorization: Bearer` header over TLS, without cookies. Never put it in a URL. An administrator can list or revoke all tokens; other users can manage only their own. The effective role cannot exceed the account's live role. An expired or revoked token, a disabled account, or an address outside its CIDR policy is denied.

API credentials cannot administer users, tokens, security settings, or reauthentication. They do not create browser sessions. In this version the supported bearer reads are `GET /auth/me` and, for an administrator token, the two audit endpoints.

#### Configure an OpenID Connect provider

1. Set the panel's canonical public HTTPS address with `SERVOX_BASE_URL`. Register the exact `/api/v1/auth/oidc/callback` URL below that address. Use the authorization code flow with PKCE S256 and the `client_secret_basic` token-endpoint authentication method.
2. As an administrator, reauthenticate, then open **Настройки**. Set the HTTPS issuer, client ID and write-only client secret. Include the `openid` scope. Choose the name and group claims, map groups to panel roles, and decide whether new identities may be created. With an email-domain allowlist, the provider must supply a verified matching address. Servox identifies users solely by issuer and subject, never by email.
3. Save, then use the provider test button. It verifies reachability and discovery metadata, **not** a user's membership, credentials, or ability to sign in. The panel validates outbound destinations. Loopback and link-local destinations remain forbidden; `SERVOX_OUTBOUND_ALLOW_PRIVATE=1` additionally permits eligible private networks and internal DNS names.
4. Sign in through the provider in a separate browser session and confirm the mapped administrator can use the panel. Keep a working local administrator until this succeeds. Without explicit trust in the provider's MFA, local enrollment and a local second factor remain in force when required. Trusted provider reauthentication requests fresh authentication and verifies the returned authentication time.
5. Turn off local sign-in only after a fully authenticated administrator from the current provider configuration has been verified. Re-enable local sign-in before changing or disabling that configuration. Changing provider configuration invalidates its outstanding sign-ins, sessions, and API tokens.

The browser's OIDC state cookie lasts 10 minutes, is HTTP-only, host-only, and SameSite=Lax for the provider callback. On HTTPS it is Secure and uses the `__Host-` prefix and required root path; the local HTTP development cookie is scoped to the OIDC endpoint instead. Session and second-factor cookies remain SameSite=Strict. Client secrets are sealed in storage and included in atomic master-key rotation; a settings read never returns them or their ciphertext.

If the provider is unavailable, an authorized local operator with access to the private data directory and master key can run `servox admin enable-local-login` on the Servox machine and sign in with an existing active local administrator. The command restores the method; it does not create an account or print a credential.

### Server catalog: available behavior

The **Servers** catalog stores operator-entered metadata. Creating or reviewing a draft, selecting rows, filtering or opening a card does not contact a machine, authenticate, import credentials, start a terminal or enqueue remote work. A stored host is text, never an outbound link.

#### Cards and recorded state

Open **Каталог серверов**. Create a card with a name, an address without scheme or port, and a separate port (1–65535). Optional country is an assigned uppercase ISO 3166-1 alpha-2 code. Tags are lowercase, start with a letter or digit, and may contain underscores and hyphens; at most 20 tags of at most 32 characters. A section groups cards; renaming/deleting it does not delete cards. Search matches literal names and addresses, including `%` and `_`; case and canonically equivalent Unicode spellings compare alike. Section, country, tag and recorded status filters may be combined.

Newly created cards show **Доступность не проверялась**. All seven stored statuses can be filtered. Managed/imported states, including stored `online`, are explicitly historical, never a new live check. Local cards may record identity mismatch or DNS failure; neither a signed key exchange nor a successful one-time authentication sets `online`.

| Operation | Minimum access |
| --- | --- |
| List/read sections, tags, and cards | Viewer |
| Set/clear a local card's or a reviewed page-selected batch's maintenance deadline | Operator |
| Create/edit card metadata and sections | Administrator |
| Forget a local card | Administrator, fresh step-up, exact current name |
| Inspect a public key, accept/replace a public pin, verify one-time access | Administrator, fresh step-up, locally owned card and explicitly allowed endpoint |
| Read/issue/discard a local-only service-key draft | Administrator, fresh step-up, locally owned pinned card; issue/discard require actual HTTPS and exact current name/revision |
| Prove the current service-key draft once | Administrator, fresh step-up, actual HTTPS, exact owner-opted-in numeric endpoint, current name/revision/draft fingerprint and pinned host identity |
| Stage, prove, promote or discard a local replacement candidate | Administrator, fresh step-up, actual HTTPS, exact name/revision/current and (when present) candidate fingerprint; proof and promotion also require the same separately opted-in literal endpoint, current pin and policy |

An unrestricted authenticated browser session is required; bearer tokens gain no catalog rights. Existing origin and CSRF checks apply. The actual one-time credential request requires direct TLS or a trusted HTTPS-terminating reverse proxy's unambiguous HTTPS claim; a configured base URL alone is insufficient.

Maintenance is a stored window later than now and at most 30 days ahead; `null` clears it. Forget removes only a local card, public pin and any recognized local-only sealed service-key draft and its dependent local candidate without network I/O. It does not erase encrypted copies in historical backups or revoke any external key. Active or indeterminate runs, unresolved alerts, an active terminal or recorded dependent servers prevent removal. Completed job/terminal history retains the name and audit retains its numeric target. Managed/imported records and operational dependencies remain read-only; absence of credentials is not proof of local ownership.

#### API

All paths below start with `/api/v1`. IDs are canonical positive decimal strings. Collections have `items` and `total`; empty collections are arrays.

- `GET /groups`; `POST /groups` or `PATCH /groups/{id}` with `name` and optional integer `position` (0–1,000,000); `DELETE /groups/{id}` detaches local cards and refuses if it would disturb managed data.
- `GET /tags` lists assigned tags; replace/remove assignments using a card's `tags` array.
- `GET /servers` accepts `group_id`, `country`, `tag`, `status` (stored enum `provisioning`, `online`, `offline`, `unknown`, `error`, `host_key_mismatch`, `auth_failed`), `q`, `page` (one-based), and `limit` (default 20, maximum 200).
- `GET /servers/{id}` adds detail-only `recorded_facts` (string `os_id`, `os_version`, `kernel`, `arch`; empty unavailable), `host_key` (string `fingerprint`, `key_type`, `pinned_at`; all empty when unpinned or managed), `jump_topology` (nullable decimal-string `jump_server_id`, `topology_state`, nonnegative integer `dependent_count`), `last_access_check` (fixed string `state` and canonical UTC RFC3339 `at` with nine fractional digits; empty strings when absent or managed), and `endpoint_revision` (opaque lowercase 64-hex digest for a locally owned card; empty for managed). These are omitted from collections/mutations. The revision binds raw committed card fields and its public pin; it is an equality precondition, not an address, credential, trust proof or permission. Local metadata, maintenance, pin and draft mutations advance the committed update timestamp monotonically, including repeated operations in one clock tick.
- `POST /servers` requires `name`, `host`, `port`; optional `group_id` (nullable), `country`, `description`, `tags`. Nonempty `PATCH /servers/{id}` changes only supplied fields. Credential, bastion, provisioning and computed-status fields are not accepted. The address and port of a pinned local card cannot change in place (409 `conflict_state`); metadata edits, maintenance and confirmed local forget remain.
- `PUT /servers/{id}/maintenance` requires `until` (RFC 3339 instant or null). `PUT /servers/maintenance` is the bounded bulk counterpart described below. `DELETE /servers/{id}` requires mode `forget` and `confirm_name`. A recorded inbound dependency yields 409 `jump_in_use` after exact name confirmation, independently of jump setting or status. No remote action.

#### Local bulk maintenance

The list selection remains scoped to the current page (up to 20 entries). Operators and administrators with an unrestricted interactive session may explicitly open a maintenance review for selected local cards; viewers retain selection and read-only access. Managed/imported or mixed selections cannot be silently reduced to an editable subset. The review reads only the selected saved details, shows their current names, addresses, ports and maintenance deadlines, and captures each canonical revision. Set a common future deadline (at most 30 days ahead) or clear the deadline with a deliberate confirmation. This is the existing local maintenance-window metadata operation, not a remote effect, alert-suppression engine, or change to notification delivery.

`PUT /servers/maintenance` requires exactly `targets` (1–20 unique objects containing canonical string `server_id` and lowercase 64-hex `endpoint_revision`) and `until` (RFC3339 instant or null). IDs follow the same 1–15 digit positive decimal wire rule as other catalog endpoints. Duplicate or unexpected keys, duplicate IDs, wrong types, missing/empty/oversized collections and invalid revisions are 400 (`invalid_json`, field `targets`); missing/invalid deadline is 400 `until_invalid`. Body ingress is limited to the smaller of the configured global limit and 4 KiB, including chunked requests. Same browser cookie role, origin, CSRF, restricted-session and bearer denial rules as single maintenance. Reauthorization and all local-card classifications and exact revision checks occur in the same SQLite writer transaction before changes. A stale, missing, managed or malformed target gives 409 `conflict_state`; none of the selected cards is changed. Each successful row uses the same canonical maintenance validation and monotonic update timestamp as the single-card operation. Success returns 200 with `{items,total}` in request order, containing only ordinary catalog metadata (no detail revisions). A fixed `server.maintenance_bulk` audit is written for each trusted numeric target in the same transaction, and any write or audit failure rolls back every target. Failure audits do not bind unverified target IDs or store the submitted list, revisions or deadline. No automatic replay, no client-side loop of single mutations, and no skipped members. Stale or uncertain outcomes require a new local catalog refresh/review before another explicit action. Only a documented status/code in a closed parsed JSON error envelope, with a matching nonempty request ID in both body and response header and a JSON media type, can indicate a definite refusal. Empty, malformed, intermediary and uncorrelated responses (including an HTTP 400 with a request ID header alone) require reconciliation, not a claim that no update occurred.

The administrator's standalone `/servers/new` wizard has three steps: enter local metadata, review and explicitly save one local card, then optionally inspect and confirm its public host key. The quick-create dialog remains a local metadata-only alternative. The wizard never takes remote login credentials, invokes preparation, or automatically requests a fingerprint. Immediately before a create request, the browser records only the non-secret `?pending=1` URL marker; a full, valid successful create response supplies the canonical numeric ID for `?card=<id>` and the wizard fetches the authoritative detail. Reloading a saved step reads this card only. Reloading an in-flight or ambiguous save (including malformed success or disconnected response) requires the operator to check the catalog instead of silently resending or showing a fresh create form. A documented validation or duplicate-name refusal with the same validated error-envelope shape and request ID correlation may be corrected and submitted by another deliberate click. An uncorrelated response keeps the pending marker and requires checking the catalog, even if its status/code looks like a documented refusal. Invalid resume markers fail closed; an authentication redirect preserves only the canonical wizard resume path, never arbitrary address or secret input. Cancel before save writes nothing; finish or leave after save retains the local card and does not undo a submitted pin decision. There is no automatic deletion.

The third step reuses the existing host-key UI, fresh administrator step-up, saved endpoint revision and explicit owner allowlist; entry, reload, refreshed identity and stale-card refresh are local reads only. A signed list is obtained only by an explicit click, its selected key is confirmed against an independently entered fingerprint, and an authoritative detail read after acceptance reports the actual stored pin. A pre-existing or newly pinned card can be finished; the wizard displays the saved identity and its historical status, prominently warning about a recorded mismatch instead of implying a fresh proof. A local unpinned card may be left without a pin. Managed or malformed card/trust projections do not enable a request. Changed revisions, denial, and mismatch require separate user actions and never replay a request. No new transport endpoints, privileges, private key handling, network scan of addresses, activation, or service login are introduced.

The accessible detail tabs present overview, historical facts, maintenance and permitted trust/access actions. Bounded historical fields are stripped of controls and escapes; only recognized OS/architecture identifiers and structured version/kernel releases appear. Invalid values are empty. No raw peer diagnostics or credentials. Topology is read-only: `direct` if no outgoing reference; `jump_disabled` if the setting is not JSON true; otherwise `jump_invalid` for missing/nonpositive/self/multihop parent, `jump_unreachable` for a parent not recorded online, or `recorded_valid` for a structurally valid one-hop reference to a recorded online parent. None proves forwarding or live reachability.

#### Exact endpoint policy

Default is deny. Startup-only `SERVOX_HOSTKEY_TARGETS` permits distinct canonical literal private/loopback IP:port pairs. Optional `SERVOX_HOSTKEY_NAMES` maps exact canonical lowercase ASCII DNS names with port to an independently allowed numeric private/loopback pair with the same port. No wildcard, suffix matching, single-label names, mapped/zoned aliases, unspecified, multicast, link-local, public, or known metadata destinations. The policy is copied at startup; request data cannot modify it. `ssh.deny_cidrs` takes precedence; invalid policy fails closed.

A literal does not resolve. Before every connection in an explicit inspection or verification, an explicitly mapped saved name gets a context-bounded absolute-name lookup (two-second deadline, no application retry). Every returned address must be the one independently allowed numeric IP. The SSH boundary receives the static numeric endpoint, not an address supplied by the resolver. Unknown, unapproved, stale or denied targets do not resolve. Authorization, policy, selected card and revision are checked before each lookup, after lookup and before each dial, then again before delivering an outcome. Failed or changed resolution returns fixed 502 `unreachable`, records an offline DNS observation only for eligible unknown/offline local cards and never overwrites a recorded host key mismatch. The observation and its fixed 502 terminal audit commit in the same transaction; an audit failure rolls back the state change, and the middleware does not duplicate a committed terminal event. No answer/error text is returned or logged. Exact-name queries are single-flight with a ten-second cooldown per explicit action, not per probe; all of its lookups and signed exchanges share a ten-second deadline.

#### Inspection and explicit public pin

`POST /servers/hostkey-scan` selects exactly one saved local card using `server_id` and `endpoint_revision`, not a request address. Malformed revision is 400; different committed snapshot is 409 `conflict_state` before connecting. One deliberate action proves the supported offered key types by at most five sequential signed exchanges over the same independently allowed numeric endpoint: ed25519 first, then ECDSA P-256, P-384, P-521 and RSA (SHA-2 signatures only). Each connection stops before authentication, without credentials or channels, and each requires current authorization, policy and revision; exact names are resolved before each dial. A typed SSH host-key algorithm negotiation absence skips only that type; any other failure or cancellation discards the entire list, without retries or partial trust. At most one proven key per supported type is reported, not an inventory of every key file on the peer. Success contains canonical unpadded SHA256 `fingerprint` and `key_type` of the preferred first member, plus `keys` (one to five unique type/fingerprint pairs in preference order). The RSA public key type is `ssh-rsa`; SHA-1 negotiation is not enabled. An observation is not automatically a trust anchor. Only absence of the exact current pin from the complete supported list records `host_key_mismatch` and a durable audited `server.host_key_changed` transition; a matching nonpreferred pin clears a previous mismatch just like a preferred pin. Incomplete results cannot establish a changed identity. The original pin remains unchanged. Repeated mismatch observations retain their own terminal audit without repeating the transition event.

Compare the proposed fingerprint independently through a trusted channel. `POST /servers/{id}/hostkey/accept` accepts exactly the string fields `endpoint_revision`, `fingerprint`, `key_type`, `previous_fingerprint`, `previous_key_type` (both previous fields empty for first acceptance). The previous pin and revision must match. The user explicitly selects one observed key and independently enters its full expected fingerprint; a fresh signed exchange constrained to that selected type must prove the exact proposed type and digest, not a preferred substitute. A changed snapshot gives 409 `conflict_state`; a different offered key or absent selected type gives 409 `host_key_mismatch`. Refusal of a replacement of another type does not establish that the old pin is missing. Success contains `old` and `new`, each with `fingerprint` and `key_type`. Public metadata is pinned atomically, retaining local ownership. No credential, privilege or session is installed. No automatic trust-on-first-use, change or retry. A stale revision clears an observation and requires an explicit detail refresh and separate new action.

#### One-time access verification

Only a saved local card with validated current public pin is eligible. `POST /servers/{id}/verify-access` requires actual HTTPS transport, unrestricted administrator cookie and current step-up. One explicit authentication attempt; no automatic retry, fallback, forwarding, session channel, command or preparation. Host key callback must match both saved type and SHA256 before transmitting credentials. Credential ingress is capped before any application body read at the smaller of the configured global limit and 32 KiB, including chunked requests. The handler reads only after TLS/session/role/step-up checks, into one bounded owned buffer; even partial or overflow reads are wiped. HTTP/1 credential requests close the connection rather than trying to reuse an unread body, expiring the read deadline before body close. This bounds application reads, not bytes already buffered by TLS/HTTP transport. Exactly `endpoint_revision`, `username`, `method`, and either `password` (method `password`) or `private_key` and `passphrase` (method `key`). Username is 1–32 lowercase ASCII account characters starting with letter or underscore. Password/passphrase at most 1024 UTF-8 bytes; password nonempty, passphrase may be empty; secrets not trimmed, NUL and malformed/replacement Unicode rejected. Private key at most 16384 bytes, standard OpenSSH PEM only; encrypted keys restricted to bounded bcrypt work (1–32 rounds), supported ordinary key types and RSA 2048–4096 bits with SHA-2 signatures only. Unsupported formats or credentials return fixed validation errors. The request never accepts sudo secrets, agent, SSH config, command or alternate target.

Success returns only `{"verified":true}`: that one supplied authentication method was accepted by the pinned endpoint at the time, not persistent access, a prepared server or live availability. Transport closes immediately and is not retained. Different signed host key fails before authentication with fixed 409 `host_key_mismatch`; failed authentication is 502 `auth_failed`. One SSH operation in flight and shared global ten-second cooldown; three conservatively classified authentication-check failures in five minutes temporarily block further access checks of that exact endpoint. This existing limiter also counts uncertain post-pin failures for safety; it is not evidence that three credentials were rejected. The pinned SSH library does not expose a distinct reliable typed client-side authentication rejection for all cases (transport errors and incomplete authentication may share the same fixed outcome). Permission, exact revision and policy are rechecked before releasing a result. The UI never automatically resubmits secrets after stale state, step-up or refresh. Mutable request and credential copies are wiped on completion/error as far as the runtime permits. Go/SSH may retain transient immutable or parsed copies until collection; no guarantee of forensic memory erasure. Credentials, account input, raw peer text and request bodies are absent from database rows, logs, audit and responses. This one-time verification does not issue, store or use a service credential.

For a still-authorized, revision-matching pinned verification, a confirmed success saves only the fixed historical outcome `verified` and its UTC completion time; the existing conservative `auth_failed` HTTP failure category saves `unconfirmed`, not a proven peer rejection. The state and terminal audit commit together (an audit failure rolls back the observation). Denial, throttling, malformed credentials, pre-pin connectivity failure, and stale/canceled requests do not create an observation. Neither outcome sets `online` or `auth_failed` on a local card. The local transition table changes `unknown`, `offline` or `host_key_mismatch` only for matching/mismatching signed identity evidence, DNS observation, or a successful pinned manual authentication; DNS and unconfirmed authentication cannot erase mismatch. Successful pinned authentication returns to `unknown`. Pin replacement with a different key clears the old historical observation; reconfirming the same key preserves it, and local forget removes it. An invalid or inconsistent local observation marker makes the card read-only. The detail-only projection and the accessible card display expose a fixed result and time without any account, secret, peer diagnostics or new remote operation. The browser hides the observation whenever its pinned revision is missing or invalidated by a conflict or mismatch, until an authoritative local detail refresh. A local metadata refresh after a result, or at the user's request, never starts another verification. The temporal observation is not a durable authentication-refusal counter, connection pool, or scheduled health check.


#### Local-only service-key draft

`GET /servers/{id}/service-key` reads only a recognized pinned local card's public draft metadata. It requires an unrestricted administrator cookie and current step-up, and actual HTTPS or verified direct loopback HTTP. The direct HTTP exception requires a numeric loopback TCP peer and canonical loopback Host, matching the configured origin if set, without reverse-proxy mode or forwarding claims. The browser must have a trustworthy context with WebCrypto to verify the public fingerprint; otherwise it makes no draft request or pin-replacement preflight and explains the HTTPS requirement. The same role and freshness are checked atomically with every mutation; actual HTTPS is required for `POST` and `DELETE`. No bearer access. Responses use status 200 and exactly `state` (`absent` or `local_only`), `public_key`, `fingerprint`, `created_at`, `endpoint_revision`, `proof_available` (boolean), and `last_proof` (null or the fixed historical observation below). The public key, fingerprint and creation time are empty for absent; otherwise the public line is canonical `ssh-ed25519 <base64>` with no options or comment, the fingerprint is canonical unpadded SHA256, and the creation time is canonical UTC RFC3339 with nine fractional digits. Neither the seed nor its sealed ciphertext is returned.

`POST /servers/{id}/service-key` requires exactly `endpoint_revision` and the typed, current `confirm_name`. A pinned local card with no existing draft and no recorded mismatch can generate one random Ed25519 seed on the panel only. Different cards have independent generated keys and a duplicate canonical public key is rejected. The 32-byte seed is sealed in the existing `server_credential.private_key_enc` column with purpose/record-ID AAD and the existing master-key rekey procedure. The canonical public metadata and the `inventory.key.<id>=local-v1` marker commit together with the audit; both `rotate_after` and `prev_public_key` remain empty. A local marker and recognized inactive row shape must agree; the same canonical public-wire and creation-time validator classifies the card in the catalog collection, detail, and any inspection target. On malformed or unmarked rows all local-only projections and mutations fail closed or remain read-only, without reading private key material. Issuance makes no remote connection. The only permitted uses of the stored seed are the separately opted-in explicit proof below and validation of its identity during explicitly confirmed local promotion; no code activates the draft, installs it on a server, exports private material or uses it for a channel. Future managed-credential consumers must explicitly exclude this local-only marker. The UI describes it as a local draft and any proof as a historical observation, not an installed or managed service credential.

`DELETE /servers/{id}/service-key` requires exactly `endpoint_revision`, `confirm_name`, and `expected_fingerprint` matching the current local draft. It removes only that local row and marker, including when the card currently records a host-key mismatch. A staged replacement candidate must first be explicitly discarded or promoted; current discard cannot silently discard it. A stale revision, different digest, duplicate issuance, unpinned/managed card or mismatch at issuance yields 409 `conflict_state`; an incorrect name gives 400 `confirmation_required`. Pin replacement is refused before a handshake while a local draft exists; explicitly discard first. After an authorized lookup of a committed card, a failed draft read, issue or discard is audited against its numeric server/entity ID, without address, typed name, key or fingerprint. Unknown or unauthorized targets never bind an ID to the failure audit. Each successful draft mutation advances the card revision and the response carries the new revision. Refresh before another mutation. No automatic retry or replay after step-up. The local forget action also removes a recognized draft and marker, retaining the usual dependency and running-work guards. Deletion does not claim remote revocation, secure erasure of SQLite/OS storage, or erasure of encrypted backups. This workflow and the staged local replacement below do not implement remote key rotation, remote authorization, managed service login or preparation.

#### One-time service draft proof

The dedicated service account and its authorization for the current public draft must already exist, having been independently managed by the owner outside the panel. Servox does not create, install, update or revoke anything on the peer. The owner must independently opt in by setting `SERVOX_SERVICE_VERIFY_TARGETS` to an exact unique literal private/loopback IP:port subset of `SERVOX_HOSTKEY_TARGETS` (default empty, no names). When enabled, `SERVOX_SERVICE_USER` must match the dedicated lowercase account name rule, excluding `root`; the panel does not assert the account's UID or privileges on the peer. There is no request-supplied account, credential, command or arbitrary signing API. The current deny CIDRs override every allowlist. Public draft reads expose only whether the current pinned nonmismatch recognized local draft is eligible by policy; they perform no SSH or DNS I/O, and do not open its sealed seed.

`POST /servers/{id}/service-key/verify` requires exactly `endpoint_revision`, the current typed `confirm_name`, and the current `expected_fingerprint` of the draft. The same unrestricted interactive administrator, fresh step-up, actual HTTPS and origin/CSRF guards apply; bearer access is refused and ingress is limited to the lower of the global limit and 2 KiB. One explicit request shares the existing ten-second deadline, single-flight, cooldown and conservative per-endpoint authentication limit. The card and policy are rechecked before dialing, before key exchange, after the signed host key is verified, before offering the sole selected public key, during local signing, and before committing. A different signed host key aborts before authentication and records the existing mismatch transition/terminal audit; no raw peer text is retained.

Only during the SSH authentication signature callback, a short local SQLite transaction rechecks the current authorization, card, endpoint, pin, exact draft and policy; it opens the 32-byte seed with the existing purpose/record-ID AAD, confirms that its derived canonical public key equals the current draft and signs the library-generated authentication transcript. The private key and owned seed are wiped on return. No database transaction spans network I/O; no private key, other key, agent or signing interface is exposed to the peer or requester. The proof offers only the selected Ed25519 public key and generates at most one signature; it never opens a channel, requests agent/X11/TCP forwarding, executes a command, or falls back to another authentication method. Acceptance without the actual signature is unconfirmed. Cancellation, stale state, mismatch, wrong AAD or derived-public mismatch cannot publish a verified observation. A valid signature already generated before local discard cannot be remotely revoked by that discard. Runtime/library copies are not claimed forensically erased.

On an accepted authentication or a conservatively unconfirmed post-pin attempt, the response is exactly HTTP 200 `{"outcome":"verified"|"unconfirmed","checked_at":"UTC timestamp"}` after the observation and its terminal audit commit together. This does not certify persistent access, actual rejection, account setup, activation or online status. The observation time is canonical UTC RFC3339 with nine fractional digits; the card revision advances independently of clock adjustment. The local marker is bound to the original card identity, literal endpoint, current host pin, exact draft fingerprint/creation and fixed configured account. Wrong-binding/malformed history is hidden; mismatch, discard, repin and forget remove it. Only the current public draft projection can display it. Other failures use the fixed input, policy, stale, mismatch, busy and transport categories; an intent and terminal audit link only a known authorized committed card and never contain peer text, input account or key data. The UI requires explicit user confirmation before every attempt and fresh authoritative card and draft reads with matching identity, changed revision and matching historical observation to show a confirmed result. A malformed or ambiguous response does not trigger a retry. The two independent synthetic loopback fixtures check each draft is accepted only by its corresponding peer and that no other key, channel or forwarding request is offered.

#### Staged local service-key replacement

A recognized local current draft is never replaced simply by generating a new key. The administrator explicitly stages at most one independently generated Ed25519 candidate on the panel, whose public key differs from every current or candidate key. The candidate is independently encrypted with the candidate table's purpose/record AAD; no remote login or write is made at issuance. The current local credential stays unchanged. The owner may independently manage authorization of the public candidate outside the panel. No remote installation, authorization mutation, revocation or instructions to modify a peer are supplied by this workflow.

All candidate routes require an unrestricted administrator cookie, fresh step-up, actual HTTPS (including reads), normal origin/CSRF guards and the lower of the global body limit and 2 KiB. No bearer access. `GET /servers/{id}/service-key/candidate` returns exactly `state` (`absent` or `local_only`), `public_key`, `fingerprint`, `created_at`, `endpoint_revision`, `current_fingerprint`, `current_created_at`, `proof_available`, `promote_available`, and `last_proof` (null or `{outcome,checked_at}`). The absent candidate fields are empty while current identity is canonical and present; both dates use UTC nine fractional digits. There is no private seed or ciphertext in any view. Malformed or misbound candidate metadata refuses the candidate operations; current key discard refuses any pending candidate. Explicit forget cascades the local candidate and current draft; no remote or backup erasure promise.

`POST /servers/{id}/service-key/candidate` requires exactly `endpoint_revision`, current typed `confirm_name` and `current_fingerprint`. `DELETE` on that route, and `POST` to its `/verify` and `/promote` subroutes, additionally require `candidate_fingerprint`. Successful issuance, discard, proof observation and promotion advance the revision when the local state change commits; the result is the same public projection, with new revision. Retiring prior promotion proof at a new verification intent does not itself advance the revision; promotion still refuses the now-absent proof, and a distinct durable attempt identity prevents an older in-flight operation from publishing a result. Delete removes only the candidate and is permitted even if the current pin is in mismatch or current opt-in is absent. Duplicate, stale or mismatched identities and invalid proof state are refused. Create does not require the remote-proof opt-in, but a pinned nonmismatch recognized local current draft is required. Neither create nor discard contacts a server.

`/verify` reuses precisely the existing one-shot service-credential transport, default-empty startup numeric subset, fixed nonroot account, exact saved pin, deny CIDRs, shared limiter and deadline. It retires any prior candidate proof and any older in-flight attempt in the committed intent before contacting the peer. A fresh random nonsecret attempt identity is recorded as `inventory.candidate-attempt.<id>` in existing metadata, never included in the public view or audit. The card, both draft identities, the exact still-active attempt identity and unchanged authorization scope are rechecked before dial, KEX, key offer, signing and final commit; only the selected candidate seed is opened under its separate AAD during the short signing transaction and its derived public key must match. No request chooses a remote account, target, private key, command, channel, forwarding, fallback, retained session or retry. A verified historical observation is never recorded without the actual signature and successful acceptance; unconfirmed acceptance is not permission to promote. A completed observation consumes its own attempt identity in the same transaction as the proof, revision and terminal audit; mismatch atomically clears both proof and attempt, so returning to a matching pin does not revive earlier authorization. A later explicit verification intent supersedes any abandoned attempt even if its own contact fails; malformed, orphaned, consumed or superseded identities cannot authorize signing or proof publication. Local discard, promotion and forget remove the marker; it contains no secret and requires no encryption or rekey transformation. Candidate proof records bind both exact public identities and creation times, original card and current pin, the proof's new revision, outcome and canonical observation time, the current panel startup generation, interactive account and session, fixed service account, exact numeric endpoint and current deny configuration plus its nonsecret revision changed atomically by every supported deny-policy write (even if a prior value is restored). Invalid scope, changed revision, mismatch or restart hides the proof; a new explicit attempt is required. The five-minute promotion period starts at the final authorized observation. The audit contains only fixed actions/outcomes and known numeric targets, not key material or peer text.

`/promote` does not contact the peer. It requires the same current authorization scope, precise current revision and both typed public identities, a verified proof no more than five minutes old (not from the future), current eligibility and fresh step-up. The current and candidate sealed seeds must derive their respective known public keys. In one transaction it decrypts the candidate under its candidate AAD, seals it anew under the current credential AAD, replaces only the local current public/seed/creation fields, clears the candidate and prior current proof, advances the revision and commits the audit. Until this transaction commits, the existing current row is unchanged. No promotion or remote revocation is implied by an unsuccessful/unconfirmed check. Successful local promotion does not assert remote removal of the previous public key, activation, online status, working managed access, uninterrupted running sessions, or scheduled rotation. The UI presents separate current and candidate identities, verifies their public wire metadata in a trustworthy browser, explicitly confirms typed name and fingerprints, and reconciles each response with fresh authoritative card and public key views. No automatic replay following cancellation, staleness, mismatch or ambiguous responses. S4.8 advances only to partial.

#### One-time structured OS facts observation

Use the recorded-facts tab only when an unrestricted administrator sees an available action on a current local, pinned, nonmismatch card. Availability is a local policy projection, not reachability; the detail read performs no DNS or SSH operation. The owner must explicitly configure `SERVOX_FACTS_TARGETS` at startup as a unique exact subset of `SERVOX_HOSTKEY_TARGETS` (default empty). This additional capability is never implicitly enabled by the existing inspection allowlist. Only a card with an exact literal numeric private/loopback pair is eligible, and current `ssh.deny_cidrs` takes precedence. Saved names are deliberately unavailable for this operation. Existing name-based public inspection and access verification remain unchanged.

`POST /servers/{id}/facts/inspect` uses the exact same bounded one-use credential fields, HTTPS transport, cookie/origin protections and current administrator step-up as access verification, with no bearer support. One explicit action shares the existing endpoint single-flight, cooldown, conservative authentication attempt window and ten-second deadline. It verifies the current saved public pin before the sole authentication attempt; it rechecks the account, step-up, revision, exact endpoint and policy before dialing, before opening the one channel and before committing. The only command reads `/etc/os-release` as data, and obtains the kernel release and architecture through fixed `uname` invocations. There is no supplied command, argument, PTY, sudo, arbitrary file path, shell evaluation of the release file, forwarding, retained session or retry. The ordinary verify-access operation still never opens a channel.

At most 16 KiB of stdout is retained in a bounded owned buffer; output overflow, any stderr, cancellation, command failure or a malformed/incomplete response fails closed. Parse exactly the supported `ID` and `VERSION_ID` fields and the two structured uname values; reject duplicates, control/escape characters or unknown/invalid values. Only four bounded values (`os_id`, `os_version`, `kernel`, `arch`) and a canonical UTC observation time can be saved. No raw peer text, raw output, peer error, credentials or command diagnostics are returned, logged or written to audit/database. The response is fixed 200 `{recorded_facts,recorded_facts_at}` after the facts and terminal audit commit together; command/data failure is fixed 502 `facts_check_failed`, other authentication, transport, policy and stale decisions use the existing categories. Credentials and mutable response buffers are wiped where owned; library-managed copies are not guaranteed erased.

Local observations are stored as a canonical separate local metadata record bound to the card's original identity and current pin, not as imported managed OS columns. An accepted observation advances the card revision without asserting online, provisioning status, managed access or service credential use. `GET /servers/{id}` projects the four fields plus `recorded_facts_at` (empty if absent or imported without an observation time), and `facts_available` (true only for eligible administrators). Invalid or wrong-identity records are never displayed; mismatch, repinning and local forget remove the observation. Older imported fields still use the existing safe historical projection. The UI refreshes the authoritative card after successful observation; a success notice requires the same current pin and a changed valid revision with the matching recorded facts and time. Only a documented correlated JSON error envelope is a definite refusal; an intermediary or malformed response, cancellation, ambiguity or staleness requires explicit reconciliation and a new deliberate action. A narrow mutation response, missing or invalid revision/pin, or mismatch cannot retain a previous timed observation; actual imported untimed safe fields remain historical. There is no automatic check. The disposable Debian integration uses only its unprivileged generated account and a forced exact command, never an actual user's host or key.

#### Audit and verification boundary

The mismatch state transition and its durable audit event commit atomically with the terminal audit; repeated observations do not duplicate the transition. Audits contain actor, action, stable numeric target where known and outcome, not the host, address, revision, fingerprints, supplied account, secrets or raw diagnostics. A committed intent precedes each allowed lookup/handshake. After committed intent, only a short bounded terminal SQLite audit may outlive a canceled request (499 cancellation, 504 expiry); no connection or authorization is resumed. SQLite transactions do not span DNS, SSH I/O or prolonged request reads. Errors use fixed input/session, denied, busy, conflict and check-failure categories.

`make inventory-check` covers the current local catalog, permissions, atomic bulk maintenance and per-target audit/rollback, recorded topology, explicit pin decisions, mismatch prevention, distinct sealed local service-key drafts and lifecycle/rollback/rekey, the two-card separately opted-in real signed service-key proof and zero-channel isolation, the real synthetic candidate-only proof and atomic local promotion, bounded one-time credential verification and verified/unconfirmed historical observation on synthetic loopback, independently opted-in structured OS facts and parser/audit/rollback, exact-name resolver fixtures and denied/stale target cases. The app browser suite uses isolated data; Debian integration includes a synthetic IPv6 loopback handshake and the fixed read-only facts with the disposable loopback testhost; the attached development computer cannot currently bind IPv6 loopback (address unavailable), so that check is reserved for hosted integration. No actual user host, external target, credential or remote state is used in development. Pin and access verification do not certify a preparation or management workflow.

S4.1 and S4.11 are complete. S4.2 is covered under the exact owner-allowlisted policy (complete bounded supported-type signed list; no authentication); S4.3 partial (one-time access check, not onboarding or sudo); S4.6 partial (bounded manual attempts and conservative endpoint throttling, not a proven three-refusal state, pooled channels or reconnect); S4.7 partial (explicit local pin/mismatch resistance, no managed transport/event pipeline); S4.8 partial (explicit separate sealed local candidate, one-shot pinned proof and fresh atomic local promotion, no remote installation/removal, scheduled rotation or session/job continuity); S4.9 partial (local forget and local draft removal, no remote cleanup or managed credential deletion); S4.10 partial (explicit local identity/DNS/success transition reducer and historical verified/unconfirmed manual access observations, no full managed state machine or periodic authenticated health checks); S4.12 covered for the exact key-isolation criterion (the independently reviewed `TestS4_12ServiceProofTwoCardsActualPanelHandler` uses real signed authentication through the current guarded one-time path: two independent synthetic peers accept their own distinct sealed Ed25519 draft, no other key, private material, agent/X11 forwarding, channel or global request is sent). This is not completion of credential installation, activation, rotation, a connection pool or bastion transport; future consumers must retain these isolation safeguards; S4.13 partial (safe historical rendering and separately opted-in fixed OS facts ingestion, no broader peer-output/error ingestion or preparation workflow); S4.14 partial (each implemented connection rechecks strict opt-in DNS, with atomic offline observation on change; literal IPv6/nonstandard port covered, no managed reconnect); S4.15 partial (filters, selection, tabs and a three-step local add wizard with explicit guarded fingerprint selection/confirmation, unpinned completion, responsive/accessible checks and safe create-resume handling; the selected-card maintenance set/clear bulk action is available; broader actions and the full access/bastion/key-issuance enrollment workflow remain incomplete); S4.16–17 partial (recorded graph validation and deletion guard, no active setting mutation or forwarding). S4.4–5 and S4.18 remain unimplemented: no automated remote creation of users, authorized keys or sudoers, rollback of remote preparation, service key activation/rotation/revocation, channel pool, or bastion transport for future workloads. Exactly 4 acceptance criteria are covered (S4.1, S4.2, S4.11, S4.12), 11 are partial and 3 are unimplemented. Complete-stage CI boundary remains **3**. The separate whole-project trace intentionally reports missing future work instead of treating scoped inventory as a complete server-management stage.

---

## 8. Validation

`internal/validate`, pure functions that do not import the storage:

```go
type Code string // "<field>_required" | "<field>_too_long" | "<field>_invalid" | "<field>_out_of_range" | codes from the list below

func ParseID(raw string) (int64, bool)
func User(in UserInput) (UserInput, Code)
func Password(pw, username string) Code
func Server(in ServerInput) (ServerInput, Code)
func Host(raw string) (string, Code)
func Group(in GroupInput) (GroupInput, Code)
func Tag(raw string) (string, Code)
func Template(in TemplateInput) (TemplateInput, Code)
func Variable(in VariableInput) (VariableInput, Code)
func JobRequest(in JobRequestInput) (JobRequestInput, Code)
func Schedule(in ScheduleInput) (ScheduleInput, Code)
func Cron(expr string) Code
func Workflow(in WorkflowInput) (WorkflowInput, Code)
func AutomationRule(in AutomationRuleInput) (AutomationRuleInput, Code)
func AlertRule(in AlertRuleInput) (AlertRuleInput, Code)
func Channel(in ChannelInput) (ChannelInput, Code)
func QuietHours(in QuietHoursInput) Code
func Silence(in SilenceInput) (SilenceInput, Code)
func AnsibleProject(in AnsibleProjectInput) (AnsibleProjectInput, Code)
func AnsiblePath(p string) Code
func Setting(key string, raw []byte) Code
func Locale(raw string) (Locale, bool)
```

Additional codes (not derivable from a field and a rule): `invalid_json`, `body_too_large`, `invalid_credentials`, `unauthenticated`, `forbidden`, `rate_limited`, `totp_invalid`, `recovery_code_invalid`, `setup_token_invalid`, `step_up_required`, `confirmation_required`, `password_too_short`, `password_too_long`, `password_equals_username`, `username_taken`, `name_taken`, `slug_taken`, `last_admin`, `idempotency_key_required`, `idempotency_conflict`, `no_targets`, `cron_invalid`, `host_invalid`, `port_out_of_range`, `template_builtin_readonly`, `rollback_unsupported`, `os_unsupported`, `privilege_required`, `server_busy`, `host_key_mismatch`, `auth_failed`, `unreachable`, `jump_invalid`, `jump_in_use`, `jump_disabled`, `jump_unreachable`, `jump_forwarding_denied`, `metric_in_use`, `metric_policy_core_protected`, `exporter_unsupported_init`, `ansible_unavailable`, `ansible_sandbox_unavailable`, `outbound_denied`, `secret_decrypt_failed`, `conflict_state`, `not_found`.

Field limits:

| field                      | required     | maximum / format                                                               |
| -------------------------- | ------------ | ------------------------------------------------------------------------------ |
| `username`                 | yes          | 3-32 characters, `^[a-z0-9][a-z0-9._-]*$` after conversion to lower case       |
| `display_name`             | no           | 64 characters                                                                  |
| `email`                    | no           | 254 characters, address format                                                 |
| `password`                 | yes          | 12-128 characters, not equal to the username                                   |
| `server.name`              | yes          | 64 characters                                                                  |
| `server.host`              | yes          | 253 characters, host name, IPv4 or IPv6 without scheme, path and port          |
| `server.port`              | yes          | 1-65535                                                                        |
| `server.description`       | no           | 500 characters                                                                 |
| `server.country`           | no           | 2 capital Latin letters                                                        |
| `server.jump_server_id`    | no           | id of an existing server that has no bastion of its own, not the server itself |
| `metric_policy.name`       | yes          | 64 characters                                                                  |
| `metric_policy.match_name` | yes          | 200 characters, `^[A-Za-z0-9_:*?]+$`                                           |
| `metric_policy.match_labels` | no         | up to 8 pairs, key `^[a-zA-Z_][a-zA-Z0-9_]*$`, glob value up to 100 characters |
| `metric_policy.retention_days` | no       | 1-3650                                                                         |
| `tag`                      | no           | up to 20 per server, each up to 32 characters, `^[a-z0-9][a-z0-9_-]*$`         |
| `group.name`               | yes          | 64 characters                                                                  |
| `template.slug`            | yes          | `^[a-z0-9][a-z0-9-]{0,63}$`                                                    |
| `template.title`           | yes          | 120 characters                                                                 |
| `template.description`     | no           | 1000 characters                                                                |
| `template.body`, `check_body`, `rollback_body` | `body` yes | 262144 bytes each, no NUL                                               |
| `template.params`          | no           | up to 32 parameters, name `^[a-z][a-z0-9_]{0,31}$`, enum value up to 64 characters |
| `variable.name`            | yes          | `^[A-Z][A-Z0-9_]{0,63}$`                                                       |
| `variable.value`           | yes          | 8192 bytes, no NUL                                                             |
| `job.title`                | no           | 120 characters                                                                 |
| `job.params.<name>`        | per the description | `string` up to 4096 characters without NUL, `int` within int64          |
| `job.options.parallelism`  | no           | 1-50                                                                           |
| `job.options.timeout_seconds` | no        | 5-86400                                                                        |
| `job.options.safe_apply_seconds` | no     | 30-900                                                                         |
| `job.options.queue_ttl_seconds` | no      | 60-604800                                                                      |
| `cron`                     | yes          | 100 characters                                                                 |
| `schedule.name`, `workflow.name`, `automation_rule.name`, `alert_rule.name`, `channel.name`, `escalation.name` | yes | 64 characters                       |
| `workflow.steps`           | yes          | 1-20 steps, `wait` at most 3600 seconds                                        |
| `automation.cooldown_seconds` | no        | 0-86400                                                                        |
| `alert_rule.for_seconds`   | no           | 0-86400                                                                        |
| `alert_rule.repeat_seconds`| no           | 0 or 300-604800                                                                |
| `channel.config.url`       | webhook: yes | 2048 characters, scheme `https` (http only with `allow_insecure`)              |
| `silence.comment`          | no           | 500 characters                                                                 |
| `silence` interval         | yes          | at most 30 days, `ends_at` later than `starts_at`                              |
| `token.name`               | yes          | 64 characters                                                                  |
| `token.expires_at`         | yes          | no later than 365 days after creation                                          |
| `ansible_project.name`     | yes          | 64 characters                                                                  |
| `ansible file path`        | yes          | relative, no `..`, no leading `/`, up to 200 characters, extensions `yml`, `yaml`, `j2`, `ini`, `cfg`, `json`, `txt`, `md` |
| `ansible file content`     | no           | 1 MiB per file, up to 500 files and 5 MiB per project                          |

Rules that apply in any project:

- Functions return an error code, not text. Texts live in the dictionaries under the keys `error.<code>` (section 17).
- A non-string in a text field is an empty value: a required field gives a "required" error, an optional one becomes an empty string.
- Length is counted in Unicode code points, not in bytes and not in UTF-16 units. Where the table says bytes, bytes are counted after normalization.
- Line endings `\r\n` and `\r` are replaced with `\n` before the length is counted and before saving.
- Edge whitespace is trimmed for names, titles and addresses, and preserved for scripts and free text. Names and addresses are normalized to NFC.
- The order of checks is fixed: type, required, normalization, length, format, range, relations between fields. Uniqueness is checked by the data layer, which returns `*_taken`. The first check that fires determines the error.
- `ParseID` accepts only a string of ASCII digits without a leading zero, no longer than 15 digits (pattern `^[1-9][0-9]{0,14}$`). Everything else (`abc`, `1.5`, `-1`, `0`, `01`, `1e3`, a space, a non-ASCII digit, 16 digits or more, a non-string) gives "empty".
- A maximum is set for every field; there are no unbounded fields.
- Validation by markup attributes (`maxlength`) does not replace server-side validation.
- NUL and control characters other than `\n` and `\t` in any text field, except script bodies, give `<field>_invalid`.

---

## 9. Tests

Goal: tests catch the breakage of any criterion and any known class of bugs. A red test means an error in the code.

Principles:

1. Tests are derived from the slice's acceptance criteria, not from the finished code. The criteria are written in section 15 before the code is written. A test encodes the criterion; it does not repeat the implementation.
2. A red test is fixed by fixing the code. A test is not deleted, weakened or skipped (`skip`, `only`, `todo`, `ignore` are forbidden by lint). If the criterion itself is wrong, that is a `CONTRACT GAP`, and the owner changes the criterion.
3. A bug found by review, by hand or in operation: first a failing test with `BUG-<n>` in its name, then the fix. The test stays forever. An example found by a property test is added as a row to the case table.
4. A forbidden kind of test: "saved it and checked that it was saved". Such a test is green even with broken validation. Every criterion with a rejection has a test for the rejection.
5. Traceability. The criterion ID is built from the slice label in the section 15 heading and the item number in the criteria list: `S1.2`, `S0A.5`, `SL.3`. The ID goes into the test name: `S1.2: rejects blank title and writes nothing`. The forms `S1.2`, `S1_2` or `s1_2` are allowed (language identifiers do not always allow a dot). `criteria` searches case- and separator-insensitively and fails if a criterion has no test in `*_test.go`, `web/src/**/*.test.ts` or `e2e/`. The mark goes at the end of the item: `(manual)` means a check by a human, `(CI: job)` means a check by a CI job named in parentheses.
6. Test names, variables and comments in tests are in English (section 11).

Levels:

| level       | where                 | what it checks                                                       | run             |
| ----------- | --------------------- | -------------------------------------------------------------------- | --------------- |
| unit        | `*_test.go`, `*.test.ts` | pure logic: validation, formatting, dictionaries, `safeRedirect`  | `gate`          |
| integration | `*_test.go`, `*.test.ts` | handlers, hooks, the data module on an isolated storage, scripts  | `gate`          |
| property    | `*_test.go`, `*.test.ts` | invariants on random inputs                                       | `gate`          |
| testhost    | `*_test.go` with the `integration` tag | a real sshd, systemd and sudo in containers         | `integration`, CI |
| e2e         | `e2e/`                | the built binary: scenarios in a browser, headers, CSRF, accessibility | CI, `gate-full` |
| load        | `e2e/` or `scripts/`  | performance budget and concurrency (slice E)                         | CI              |
| mutation    | `mut`                 | quality of the tests of pure modules                                 | CI on PRs       |

Isolation:

- Storage in tests is memory or a temporary directory, the path is set by an environment variable in the test config, and closing the connection is called at the start of every test. Tests do not touch a file with real data. Tests that need a file (migrations, backup) create it in a temporary directory and delete it.
- Handlers are called directly with the input substituted, through `internal/testutil`. Helpers check the result of a redirect, a rejection and an error.
- Time, random numbers and the network are substituted or not used. The order of tests does not affect the result.
- SSH in the slice tests is a fake in-process server (`internal/testutil`). A real sshd, systemd and sudo only in tests marked `(CI: testhost)`. There is no real Docker, Ansible or `node_exporter` in unit tests: output fixtures and stub process scripts are used.

Invariants for property tests:

- `safeRedirect(x)` for any string returns a path that starts with `/`, does not start with `//` and contains no `\`, `\r`, `\n`, and whose origin matches the site's origin.
- `QuoteShell(s)`: for any string without NUL, `bash` reads the result as exactly one word equal to `s`.
- `Redactor`: for any set of secrets and any splitting of the stream into chunks, the output contains none of the secrets.
- `Cron` and the next-run computation: for any moment in time and time zone the result is strictly later than the moment and fits the schedule; repeating the computation gives the same result.
- Alert state machine: for any sequence of observations the state is valid, `firing` does not occur earlier than `for_seconds`, there are never two open alerts for one fingerprint.
- Run state machine: any chain of valid transitions ends in a final state, and there is no transition out of a final one.
- Rollout planner: for any set of targets and parameters the order is deterministic, and the number of simultaneous runs is not greater than `parallelism`.
- `Seal` and `Open`: `Open(Seal(x)) = x`, any change to the ciphertext gives a refusal.
- `parseLocale(a, b)` for any strings and an empty value does not crash and returns one of the enabled languages (after slice L).
- Validation (`validate`): on success the required fields are non-empty, trimmed (where that is the field's rule), no longer than the limit in code points, free text without `\r`. On error, the rule named in the error code was violated.
- `parseId`: if the result is defined, its representation equals the input.

Coverage:

- The `cov` task is part of `gate`. Thresholds: 100% of lines, branches and functions for pure modules (validation, `QuoteShell`, `Redactor`, `Seal` and `Open`, cron, the alert state machine, the run state machine, the rollout planner, metric formulas, Prometheus text parsing, `safeRedirect`, language selection); at least 90% for the rest of the code. UI components are covered by e2e.
- A line without coverage is allowed only with a tool marker and a comment giving the reason. Review checks every such case.
- Coverage shows that a line was executed, not that the behavior was verified. Behavior is verified by criteria traceability and by mutations.

Mutations:

- `mut` mutates the pure modules. Threshold 80%. A surviving mutant means a weak test: add a test, do not lower the threshold.

Dictionaries and localization:

- Until slice L the dictionary tests check the default language: keys are non-empty, placeholders are consistent, there are no literals with letters of other alphabets in the code outside the dictionaries. After localization is enabled the same checks run for all languages and parity of key sets and placeholders is added.

E2E:

- The built artifact is started twice: the main instance and an instance with empty storage. Files named `empty.*` read the empty instance and write nothing. The other scenarios create their own data with unique names and do not rely on an empty state.
- Scenarios run in Chromium. Security checks (headers, CSRF, Origin) are made with requests to the API without a browser.
- Instances start with explicit environment variables: address, body limit, storage path in a temporary directory.
- What repeats across themes and languages is named in the criterion. Until slice L the check runs in the default language.


---

## 10. Checks and the gate

Tasks from the table in section 2.

- `gate` = `fmt`, `lint`, `types`, `docs`, `criteria`, `cov`. Until slice 0B `gate` = `fmt`, `lint`, `types`, `test`.
- `gate-full` = `gate`, `build`, `integration`, `e2e`.
- CI additionally runs `audit`, `secrets`, `mut`, `load` when implemented, `links`, and the required Debian fixture. The available `criteria-stage THROUGH=<reviewed-stage>` selects an inclusive trace boundary, and `gate-stage THROUGH=<reviewed-stage>` uses that trace with every other gate check unchanged.

The unqualified `criteria`, `gate` and `gate-full` cover the whole plan. Their strict trace fails when future criteria lack tests; this is a readiness result, not a pass and not a failure of a completed earlier stage. For staged delivery, the required PR job uses `make gate-stage THROUGH=<reviewed-stage>`: the same format, lint, type, documentation and coverage checks, with the trace limited to that inclusive stage. Run the other required jobs and any applicable scoped check in section 20. A failure inside that scope blocks delivery. A partial feature can be delivered with its explicit scope but does not close its stage or advance the boundary.

What each task catches:

- `fmt`: formatting differences, including documents;
- `lint`: dead code, unsafe constructs (section 18), `skip` and `only` in tests, `TODO`, `FIXME` and stubs ("not implemented");
- `types`: types, compilation without running, accessibility warnings as errors; on a clean copy of the repository the task generates the needed files itself (framework sync), otherwise it fails;
- `docs`: whether placeholders are filled, whether documents and translations are in place, whether they are up to date (section 17);
- `criteria`: every acceptance criterion has a test (section 9);
- `cov`: criteria tests and coverage thresholds;
- `e2e`: behavior of the built artifact, headers, accessibility;
- `mut`: tests of pure modules notice code corruption;
- `audit`, `secrets`: vulnerable dependencies and secrets.

Git hooks (the `hooks` task):

| hook       | what it runs                        |
| ---------- | ----------------------------------- |
| pre-commit | `fmt` and `lint` on changed files   |
| commit-msg | `commit` per the format of section 11 |
| pre-push   | `gate`                              |

Hooks give fast feedback. The local pre-push hook still invokes the strict whole-project `gate`; before the plan is complete its trace can remain red for missing future criteria. The mandatory staged delivery barrier is GitHub Actions, whose own checks are not bypassed by skipping local hooks (`--no-verify`).


---

## 11. Text convention

Code, comments, commits, test names, console and log messages: in English. UI texts live only in dictionaries (section 17). There are no literals with letters of alphabets other than Latin outside dictionaries; a test checks this.

The canonical `tech.md` and public documentation are written in English. Russian remains the product default. The final top-level README is deferred to documentation and release work; its current absence does not complete those requirements.

Commits, Conventional Commits, fixed format:

```
type(scope): summary
```

- `type` from the set `feat|fix|test|refactor|chore|docs`;
- `scope`: lowercase Latin letters, digits and a hyphen;
- `summary` in the imperative mood, starting with a lowercase letter, without a period, up to 50 characters;
- describe the concrete change. Do not put plan or specification labels or test reports in subjects. Omit the body unless a non-obvious reason warrants one;
- commit in small steps as you work, not with one commit at the end. Where possible each commit passes `types`.

Examples: `feat(servers): add group filter to list`, `test(validate): cover empty server name`. Service commits `Merge ...` and `Revert "..."` are not checked for format.

Writing rules for all prose in the project (commits, comments, README): active voice, specifics instead of generalities, no introductory phrases, no em dash, no intensifying adverbs. A comment explains the reason for a decision and does not retell the neighboring line. Do not leave commented-out code.

Before writing the README look at [https://docs.github.com/en](https://docs.github.com/en), [https://github.com/matiassingers/awesome-readme](https://github.com/matiassingers/awesome-readme), [https://www.makeareadme.com/](https://www.makeareadme.com/)


---

## 12. Definition of Done

### For one slice

1. The slice's acceptance criteria from section 15 are met. The slice's scenarios have been checked by hand in a browser or a terminal.
2. Tests are written from the criteria. For a completed stage, `gate-stage THROUGH=<reviewed-stage>` and its required jobs are green, and the scoped trace names no missing required test through that stage. Later missing criteria remain visible in the strict whole-project trace. Passing a separately named subset does not complete an unfinished stage.
3. If the product has a UI: the slice's pages and states are added to the `e2e` accessibility check list, with no violations.
4. Every new visible string is in the default-language dictionary. Other languages appear in slice L.
5. There are no new files, abstractions or dependencies beyond those described in this file.
6. There is no dead code, stubs, `TODO` or `FIXME`: unused exports, components, styles, dictionary keys.
7. The review per section 16 was done in a separate session, blocking findings were fixed, the rest were handed to the owner.
8. Commits follow the convention of section 11.
9. All required GitHub Actions checks for the declared scope pass on the final PR head; check the resulting main commit after merging.
10. `tech.md` is unchanged (a contract change goes separately, through section 13).

### For the whole product

Whole-product acceptance requires the unqualified strict `criteria`, `gate` and `gate-full` to pass, not just a stage build. The product is accepted when all slices of section 15 are closed and the criteria of slice R are met: the features from section 1 work, the non-functional requirements are confirmed by measurements, an upgrade from the previous release and a restore from a backup have been checked, the threat model of section 18 has been walked through, documents and translations are complete and proofread, and the release candidate has run for its trial period without blocking defects.


---

## 13. CONTRACT GAP

A field, type, function, route or file is missing: work stops. Issue the block and wait for an answer:

```
CONTRACT GAP
What is needed: <field/type/function>
Why: <which acceptance criterion cannot be met without it>
Proposed form: <exact signature or a column with its type>
What I do meanwhile: <a local stub inside my slice / waiting>
```

Do not write code with an invented type. Do not extend the data schema, an entity type, the data module API or the list of primitives yourself.

The contract also includes: the list of languages, the names of cookies and environment variables, the names of tasks, the format of the translation header, the `Localization` mode, the folder tree of section 3, the list of dependencies of section 2, and the non-functional requirements of section 1. A new dictionary key is not considered a contract: a slice adds keys itself, to the default-language dictionary.


---

## 14. Session behavior rules

- Think before code: state your assumptions, ask when something is ambiguous, show options instead of silently choosing.
- Simplicity: no features beyond what was asked, no abstractions for one-off code, no handling of errors that cannot happen. Real operational failures (no disk space, storage locked or corrupted, port in use) belong to slice E and are handled there by its criteria.
- Surgical changes: do not improve or refactor neighboring working code. Every changed line follows from the current task.
- One slice per session. Do not roll out the whole application at once. Declare the reviewed boundary. If only a subset is delivered, list the omitted criteria, keep the previous complete-stage boundary, and do not claim the full stage or the project is ready.
- Review is a second session in a new context, after the slice is ready, not in the same message where the code was written.
- A red test means an error in the code. Do not delete, weaken or skip the test. A test contradicts a criterion: `CONTRACT GAP`.
- You read only `tech.md` and ignore the translations.
- You write visible text into the default-language dictionary. Translations into the other languages are done in slice L and not earlier.
- A finished product leaves no stubs behind: `TODO`, `FIXME`, temporary workarounds and commented-out code do not enter a slice.


---

## 15. Stages and slices

The order is strict, top to bottom. One slice per session. A slice is closed when the Definition of Done of section 12 is met. A slice is vertical: from storage to a screen or a command. Half a slice is not closed.

The product is a finished one, so the plan has no "temporary" slices: every feature from section 1 is brought to completion in its own slice, and what makes the product operable has its own slices E, D, L, R.

Stages:

1. **Skeleton.** Slices 0A and 0B. Features do not start until the skeleton's criteria are green.
2. **Core.** Slices 1-6: secrets, authentication, audit and tokens, servers, scripts and jobs, mass operations. Without them the panel does nothing safely.
3. **Remaining features.** Slices 7-14: template catalog, terminal, monitoring, alerts, Docker, Ansible, automation, fleet overview.
4. **Operational readiness.** Slice E.
5. **Documentation.** Slice D (in the source language).
6. **Localization.** Slice L (product and documents in all languages, proofreading).
7. **Release and acceptance.** Slice R.

Criterion identifiers. A slice heading is `### Slice <label>: name`, the label consists of digits and capital Latin letters (`0A`, `3`, `E`). Criterion ID: `S<label>.<item number>`.

Slice format: **Files**, **What it does**, **Acceptance criteria** (a numbered list), **Tests** (file → criteria, edge-case tables), **Do not do**. A criterion item may end with the mark `(manual)` or `(CI: job)`.

General rules for SSH tests. Unit tests and slice tests use a fake SSH server from `internal/testutil` (in-process, on `x/crypto/ssh`: password, public key, `exec`, `pty-req`, `direct-tcpip`, SFTP, controllable connection drops and scriptable command replies). Criteria marked `(CI: testhost)` are additionally verified against a real sshd in the `testhost` container (the `integration` task).

---

### Slice 0A: application skeleton

**What to build:**

- A Go project (`go.mod`, pinned versions, the dependencies of section 2, a `Makefile` with the tasks of section 2 needed before 0B: `fmt`, `fmt-write`, `lint`, `types`, `test`, `build`, `gate`) and an SPA project (`web/`).
- `internal/config` (parsing and validation of environment variables), `internal/store` (opening two files, migrations, schema version, mapper, transactions, the API of section 5 to the extent the skeleton needs: `meta`, `setting`), `internal/validate` with `ParseID` and common helpers.
- `internal/httpapi`: a router on `net/http`, the error format of section 7, `request_id`, the headers of section 18, body limit, strict JSON parsing, checking `Origin` and the `X-Servox-Request` header, `safeRedirect`, panic handling without leaking internals, serving the embedded SPA with a fallback to `index.html`.
- `internal/i18n` and `web/src/i18n`: the default-language dictionary, the translation function, the `error.<code>` keys.
- SPA: `AppShell`, all primitives of section 6 (without product screens), theme and responsiveness, an API client (`api.ts`) with the `X-Servox-Request` header.
- The lint rules of section 18 and a ban on `skip`, `only`, `TODO`, `FIXME`, stubs. `.gitignore`, `.dockerignore`.
- `internal/testutil`: a storage factory in a temporary directory, fake clocks, HTTP test helpers.

**Acceptance criteria:**

1. `gate` is green on a project without product features. (CI: gate)
2. `servox serve` starts with a correct configuration and serves the SPA and `GET /healthz`. (manual)
3. Configuration: an invalid value (port, address, limits, listening outside loopback without TLS, `SERVOX_BEHIND_PROXY` and `SERVOX_ALLOW_INSECURE_HTTP`) terminates the process with exit code 1 and a clear message; there is no half-started process.
4. Migrations: new storage gets the schema and version 1 in both files. Storage of a previous version without a schema number opens without data loss. Storage newer than the application does not open, the error names the version.
5. Mapper: booleans and enumerations are converted to application types, time arrives as ISO 8601 UTC with `Z`, the moment in time matches the storage, an unknown enumeration value gives an error rather than an empty value.
6. Data API: a missing entity gives "empty" without an exception, changing a nonexistent one creates nothing, deleting a nonexistent one does not crash, an id is not reused, query metacharacters (`'`, `;`, `%`, `_`, `\`) are stored and searched literally.
7. `ParseID` and the general rules of section 8 (code points, `\r\n`, a non-string) hold on a case table.
8. Dictionary: keys are non-empty, placeholders are consistent, there are no literals with Cyrillic in Go and TS code outside dictionaries (except tests and comments).
9. The security headers of section 18 are present in the response for the SPA page, static files, an API response and a 404.
10. A mutating request with a foreign `Origin` gives 403, without the `X-Servox-Request` header under a cookie session 403, a body larger than the limit gives 413, an unknown field in JSON gives 400 `invalid_json`, a handler panic gives 500 with no stack in the body and with a log entry.
11. An unknown path `/api/...` gives a JSON 404, an unknown path without a dot outside `/api` serves `index.html`.
12. `safeRedirect` satisfies the table of section 18.
13. Linter: the unsafe constructs of section 18 produce an error (the test runs the linter programmatically on fixtures), including forbidden imports (`os/exec`, `database/sql`, `x/crypto/ssh`, an `net/http` client outside the allowed packages).
14. The SPA builds, `svelte-check` has no warnings, the primitives render in both themes without console errors. (CI: e2e)

**Tests:** one file per module (`config`, `validate`, `parse-id`, `db`, `data`, `i18n`, `headers`, `origin`, `redirect`, `lint-rules`), criteria 3-13 in order. Edge-case tables are written in the test itself. The primitives are covered by `vitest` (rendering, error and focus states) and viewed in `e2e`.

**Do not do:** product features, screens, a language switcher, a backup, handling of storage failures (that is slice E).

---

### Slice 0B: checks infrastructure

**What to build:**

- The scripts `check-criteria`, `check-docs`, `check-commit-msg`: each exports a pure function and runs as a command with exit code 1 on error.
- The tasks `cov`, `docs`, `criteria`, `commit`, `integration`, `e2e`, `gate-full`, `mut`, `audit`, `secrets`, `hooks`.
- Configs: coverage thresholds, mutations, e2e (two instances: the main one and an empty one), git hooks, `testhost/Dockerfile`.
- E2E: smoke, security, accessibility (the list of routes).
- CI files and dependency updates per section 20.

**Acceptance criteria:**

1. `criteria` reads section 15, builds IDs by the rule of section 9, looks for them in `*_test.go`, `web/src/**/*.test.ts` and `e2e/`, reports IDs without a test and exits with code 1. Criteria with the marks "manual" and "CI" at the end of the item are skipped.
2. `docs` reads the mode from the `Localization` line in the header of `tech.md`. A value other than `deferred` and `enabled` (the Russian source uses its own words for these two values) gives an error. In all modes `docs` exits with code 1 if `tech.md` still contains a double opening curly brace or a line with a template mark. In the `enabled` mode code 1 is also given for: a missing translation, an outdated hash in the header, a difference in heading structure, a difference in the number of code blocks, a difference in the version line.
3. `commit` accepts `feat(servers): add group filter` and `Merge branch 'x'`. It rejects: an unknown `type`, a missing `scope`, a capital first letter, a trailing period, a 51-character summary, an empty string.
4. Coverage thresholds are configured, `mut` passes with a threshold of 80%. (CI: mut)
5. The built binary starts and answers successfully, in a browser with no console errors and no CSP violations.
6. A mutating request with a foreign `Origin` gives 403, a body larger than the limit gives 413, the response has all the headers of section 18, including the CSP policy.
7. Hooks block a commit with a bad message and a push with a red gate. (manual)
8. CI runs on pull requests and pushes to the main branch and contains the jobs of section 20. (CI: gate)
9. `docs` is green for `tech.md`. (CI: gate)
10. `testhost` builds and brings up an sshd with systemd and sudo, `integration` connects to it by key. (CI: testhost)

**Tests:** `criteria`, `docs`, `commit-msg` are covered by their own tests on case tables (for `docs`, a separate case per condition of criterion 2 and for the `\r\n` normalization before hashing); criteria 5 and 6 in `e2e`.

**Do not do:** checking of the project's documents (they will appear in slice D), deploy, a runtime version matrix.

---

### Slice 1: master key and encryption of secrets

**Files:** `internal/secrets/*`, `cmd/servox` (subcommands `keygen`, `rekey`), `internal/store/meta.go`.

**What it does:** stores secrets (private SSH keys, passwords, channel tokens, OIDC secrets, vault passwords, TOTP) only in encrypted form; the master key lives outside the database; a single `Secret` type that cannot be printed by accident; an output masker.

**Acceptance criteria:**

1. `servox keygen --out <path>` creates 32 random bytes from `crypto/rand` in base64, a file with mode 0600, does not overwrite an existing file, prints a short fingerprint (8 hex characters of the key's SHA-256), and does not print the key itself.
2. Master key loading: first `$CREDENTIALS_DIRECTORY/master_key`, then `SERVOX_MASTER_KEY_FILE`, then `SERVOX_MASTER_KEY` (with a warning). A file with permissions broader than 0600, a length other than 32 bytes, an empty one or one that is not base64: the process does not start, and the message does not contain the key.
3. On Linux `prctl(PR_SET_DUMPABLE, 0)` is enabled at startup; after loading, the key is kept only in the process's memory and does not end up in the environment of child processes or in the log.
4. `Seal` and `Open`: XChaCha20-Poly1305, a random 24-byte nonce for every sealing, AAD = purpose and record id, format `v1:<base64(nonce|ciphertext)>`. Tampering with the ciphertext, a different AAD, a wrong key or an unknown version give `secret_decrypt_failed` with no partial data. The same text is sealed differently each time.
5. Key check when opening the storage: the check string in `meta` is sealed with the key; a wrong master key stops startup with the message "wrong master key" without leaking anything.
6. `servox rekey --new-key-file`: makes a backup, re-encrypts all `*_enc` columns in one transaction, writes a new check string. An interrupted operation leaves the old key working, a repeated run is safe.
7. The `Secret` type: `String()`, `%v`, `%+v`, `MarshalJSON`, `MarshalText` give `[redacted]`, the `Wipe()` method zeroes the buffer, the value is available only through `Reveal()`.
8. The `Redactor` masker: replaces known secret values (6 characters or longer) in stream lines, including their base64, URL-encoded and shell-quoted versions; a secret split by a chunk boundary is also masked (a tail of the length of the longest secret minus one is kept); property: the output never contains a registered secret.
9. Canary: after a secret is saved in storage, the files `main.db` and `main.db-wal` do not contain the plain value. (CI: gate)

**Tests:** `secrets_test.go` (criteria 1-8), `canary_test.go` (9). Tables: key formats, tampering with each field, masker boundaries on chunks of 1, 2, N bytes.

**Do not do:** KMS and HSM, key splitting by Shamir, a key derived from a password, encryption of the entire database file, automatic rotation of the master key.

---

### Slice 2: authentication, users, roles

**Files:** `internal/auth/{password,totp,session,lockout,rbac}.go`, `internal/httpapi/handlers_{setup,auth,users,me}.go`, `internal/store/{users,sessions}.go`, `web/src/routes/{setup,login,profile,users}`.

**What it does:** first run, login by password and a 2FA code, sessions, lockout on brute force, recovery codes, the roles admin, operator, viewer, user management, profile.

**Acceptance criteria:**

1. First run with no users: a one-time setup token (at least 128 bits, written to stdout and the log once) is written to the log. `GET /setup/status` returns `needs_setup: true`. `POST /setup` without the token or with a wrong one gives 403 and creates nothing; with the correct one it creates the first administrator and invalidates the token. A repeat gives 409, once users exist the route answers 404. The token is compared in constant time.
2. Passwords are stored as argon2id (memory 64 MiB, 3 passes, 2 threads, 16-byte salt, 32-byte hash) in a PHC string. Length 12-128 characters, not equal to the username (`password_too_short`, `password_too_long`, `password_equals_username`). A hash with outdated parameters is recomputed on successful login.
3. Login with an unknown name and with a wrong password: the same status, body and order of actions (for an unknown name a dummy hash is computed), the response is `invalid_credentials`.
4. Lockout: 5 failures in a row on an account lock it for 15 minutes, the next level doubles the period, the ceiling is 24 hours. A locked account answers the same way as a wrong password, even with the correct password. An administrator removes the lock, a successful login resets the counter. Per-IP limit: 10 attempts a minute, then 429 with `Retry-After`. Counters are stored in the database and survive a restart.
5. Second stage: after the password a short-lived cookie `servox_pre` is issued (5 minutes, 5 attempts), then a TOTP code (RFC 6238, SHA-1, 6 digits, 30 s step, a window of plus or minus one step) or a recovery code. A code of the same step is accepted once (`SetTOTPStep` is atomic), the TOTP secret is sealed.
6. With `auth.require_2fa`, a user without configured 2FA gets only the setup wizard after the password (QR and manual key, confirmation by code); other routes answer 403 `step_up_required` until it is completed. 10 recovery codes are issued (10 base32 characters each, shown once, stored as HMAC-SHA-256 with a key derived from the master key, a used code is invalidated).
7. Session: a 256-bit identifier, only its SHA-256 in the database, a cookie per section 18, idle `session.idle_minutes`, lifetime at most `session.absolute_hours`. Logout, password change, user disabling and role change take effect immediately (the role is read from the database on every request). A password change ends the user's other sessions.
8. Re-confirmation (`POST /auth/step-up`, password and code) opens a 5-minute window `step_up_until`. Actions from the list in section 18 without the window answer 403 `step_up_required`.
9. Roles and the permission matrix of section 18 are checked on the server in every handler: the "route, role" table from section 7 passes a test over all routes of the slice (viewer, operator, admin, anonymous).
10. Users: an administrator creates a user with a temporary password and `must_change_password`, the list has no hashes, deletion keeps authorship in history (`*_name`), the last active administrator cannot be deleted, disabled or demoted (`last_admin`), the name is unique case-insensitively (`username_taken`).
11. The CLI `servox admin create|reset-password|unlock|disable-2fa <name>` works with the panel stopped and running, writes audit (when slice 3 is ready; until then to the log).
12. Profile: language, theme, time zone, name with validation, a list of own sessions and ending them.
13. The login, 2FA setup, profile and user screens work from the keyboard, errors go through `FormField`, with no disclosure of whether a user exists. (CI: e2e)

**Tests:** `auth_test.go`, `lockout_test.go`, `totp_test.go` (RFC 6238 vectors, step replay, window boundary), `setup_test.go`, `rbac_test.go` (the matrix), `users_test.go`; e2e `login.spec.ts`. Edge-case tables: a password of 11, 12, 128, 129 code points (including emoji), a username with capitals and NFD.

**Do not do:** login via WebAuthn, password recovery by email (an administrator or the CLI does the reset), password complexity policies beyond length, SSO (slice 3).

---

### Slice 3: audit, API tokens, SSO

**Files:** `internal/audit/chain.go`, `internal/auth/{tokens,oidc}.go`, `internal/netguard/*`, `internal/httpapi/handlers_{audit,tokens,oidc,settings}.go`, `web/src/routes/{audit,settings}`.

**What it does:** an audit log with a hash chain, tokens for automation, protected outbound requests, OIDC login, a security settings page.

**Acceptance criteria:**

1. An audit record is added only through `AppendAudit`: the record's hash is the SHA-256 of the previous hash and the canonical JSON of the record, inserted in a transaction. The API and UI cannot modify or delete a record.
2. Every mutating route declares an audit action in the route table. A test walks the table and fails on a mutating route without an action. Recorded: login and login failures, logout, lockout, changes of rights and passwords, the step-up, actions on servers, denial of access (`result=denied`).
3. Audit details contain no secrets: a test feeds a "secret" value into mutating requests and searches for it in the `audit_event` table.
4. `servox audit verify` and `GET /audit/verify` find a modified, deleted or reordered record and name the first broken one. Deleting old records by age (`retention.audit_days`) saves the anchor in `meta`, verification after trimming passes.
5. `GET /audit` with filters (action, actor, server, result, interval), paginated, newest first.
6. An API token is created once (`svx_` and 43 base64url characters from 32 random bytes), the database holds the SHA-256 and an 8-character prefix. The token's role is not higher than the owner's role, an expiry is required (at most 365 days, 90 by default), an optional list of CIDRs. A revoked or expired token and a request from a foreign address give 401.
7. A token cannot create tokens, manage users and security settings, or pass the step-up (such actions require a session). `last_used_at` is updated at most once a minute.
8. `netguard`: outbound HTTP only through it; loopback, link-local and the cloud metadata address are always forbidden, private networks only with `SERVOX_OUTBOUND_ALLOW_PRIVATE=1` (also `.internal` names); the address is resolved once and the connection goes to the verified IP (protection against DNS rebinding); at most 3 redirects with re-checking; limits on time (10 s) and response size (2 MiB); the error `outbound_denied` without address details.
9. OIDC: settings (issuer, client id, sealed secret, scopes, name claim, group claim, mapping of groups to roles, `auto_create`, list of allowed email domains, `trust_idp_mfa`). The code flow with PKCE, `state` and `nonce`, a signed cookie `servox_oidc` for 10 minutes. Linking only by the pair (issuer, `sub`), not by email. The role comes from groups on every login, without a group match the login is rejected.
10. An `oidc` user has no local password, OIDC login with `trust_idp_mfa=true` skips TOTP. `auth.local_login_enabled=false` is allowed only with a verified OIDC setup and at least one administrator with `oidc`; the fallback is `servox admin enable-local-login`.
11. Settings page: data retention, session and 2FA policies, OIDC with a test button; changing protective settings requires the step-up and writes audit.
12. The audit, tokens and settings screens pass the accessibility check. (CI: e2e)

**Tests:** `chain_test.go` (tampering, deletion, trimming), `audit_routes_test.go`, `tokens_test.go`, `netguard_test.go` (an address table: `127.0.0.1`, `::1`, `169.254.169.254`, `10.0.0.1`, `[::ffff:127.0.0.1]`, decimal and octal IP, a redirect to loopback, rebinding with DNS substitution), `oidc_test.go` (a fake in-process provider).

**Do not do:** SAML, LDAP, SCIM, linking by email, sending audit to external systems.

---

### Slice 4: servers

**Files:** `internal/sshx/{pool,hostkey,bootstrap,exec,sftp}.go`, `internal/store/servers.go`, `internal/httpapi/handlers_servers.go`, `internal/testutil/fakessh.go`, `web/src/routes/servers`.

**What it does:** sections, countries, tags; adding a server by password or key with automatic key issuance; host key pinning; a connection pool; key rotation and revocation; deletion; maintenance mode; a list with filters as in the example.

**Acceptance criteria:**

1. Section, server and tags: CRUD with the validation of section 8 (an address without scheme and port, IPv6, port, ISO country, up to 20 lowercase tags, a name unique case-insensitively and in NFC). The list is filtered by section, country, tag, status and by a search over name and address (case, NFC and NFD, special characters literal).
2. `hostkey-scan` connects without authentication with a 10 s timeout and returns `SHA256:...` fingerprints and the type of the offered keys (ed25519 preferred). Addresses from `ssh.deny_cidrs` by default (cloud metadata, `0.0.0.0`) are rejected, loopback and private networks are allowed (the panel can manage itself and the local network).
3. Adding: the administrator enters the address and port, the access method (a password, or a private key with an optional passphrase), the user for the first login (root or a user with sudo, the sudo password defaults to the login password) and confirms the fingerprint (or enters the expected one beforehand, a mismatch aborts the operation before authentication). First-login data lives only in the request's memory and is wiped, and it is not in the database, log, audit or responses (canary).
4. Server preparation (`bootstrap`): the panel creates an ed25519 key, on the server idempotently creates the user `SERVOX_SERVICE_USER` with a locked password, the `.ssh` directory (0700), `authorized_keys` (0600) with the line `no-agent-forwarding,no-X11-forwarding <key> servox:<id>` (no duplicates on a repeat), determines `os_id`, version, kernel, architecture; with `PrivilegeMode=sudo` it places `/etc/sudoers.d/90-servox` via a temporary file with a `visudo -cf` check and an atomic move (0440); with `none` it does not touch sudoers. Then it logs in with the new key and runs `id`. Only after success is the status `online`. (CI: testhost)
5. A failure at any preparation step: status `error` with a code in `last_error`; a repeat continues from the point of failure, does not multiply users, keys and sudoers files; what was created in this attempt is rolled back if the server is not yet prepared.
6. Pool: one multiplexed connection per server, at most 4 simultaneous channels (configurable), keepalive 30 s (three misses count as a drop), connection timeout 10 s, reconnection with a delay from 5 s to 5 min with jitter. After 3 consecutive authentication failures the state is `auth_failed` and retries stop until a manual check (`POST /servers/{id}/check`), so as not to trigger a fail2ban ban on the server.
7. Host key: on a mismatch with the pinned one the connection is dropped before authentication, status `host_key_mismatch`, event `host_key_changed`, an audit record. A new fingerprint can be accepted only via `POST /servers/{id}/hostkey/accept` with the step-up, the response shows the old and new fingerprints, the action goes to audit.
8. Key rotation (manually and on the schedule `ssh.key_rotation_days`, 90 by default): the panel adds a new key, logs in with it, only then removes the old one and updates the database; on failure the old key stays working and the event `key_rotation_failed` is written. Rotation does not interrupt running sessions and jobs.
9. Server deletion (the step-up and typing the name): mode `cleanup` removes the key from `authorized_keys` and, optionally, sudoers, the user and `node_exporter`; mode `forget` removes the record without contacting the server (for unreachable ones). The private key is destroyed in both modes, the public key left on the server is useless. Running runs are cancelled first, job history is kept with the server's name.
10. Server status is derived from a transition table (`provisioning`, `online`, `offline`, `unknown`, `error`, `host_key_mismatch`, `auth_failed`); connectivity check every 60 s, going offline after three consecutive failures, no transition outside the table is allowed.
11. Maintenance mode: `PUT /servers/{id}/maintenance` with `until` in the future (not further than 30 days) or `null`.
12. Keys differ between servers (a test on two servers), agent forwarding and X11 are not requested, other keys and the panel's private keys do not end up on the server.
13. Strings from the server (`os_id`, version, kernel, errors) are stripped of control and escape characters before saving and display.
14. Name resolution happens on every connection, an IP change and a DNS failure move the server to `offline` without bringing down the panel; IPv6 and a non-standard port work.
15. Screens: the list (filters "All sections", "All countries", search, multi-select, as in the example), the add wizard with a fingerprint check step, a card with tabs; all states, mobile view, accessibility check. (CI: e2e)
16. Bastion (ProxyJump): `jump_server_id` points to another panel server with the status `online`. The capability is enabled by the setting `ssh.jump_enabled` (off by default, enabling requires the step-up and writes audit); with the setting off, a specified bastion is rejected with the code `jump_disabled`, and the setting cannot be turned off while dependent servers exist (`conflict_state`).
17. A chain of exactly one hop: the bastion has no bastion of its own, a self-reference and a loop are rejected with `jump_invalid`; the bastion is unreachable: dependent servers get `offline` with `last_error=jump_unreachable`, not `auth_failed`; a bastion on which servers depend cannot be deleted (`jump_in_use`); a bastion without TCP forwarding allowed gives `jump_forwarding_denied`. Host key fingerprints are pinned and checked for the bastion and the target independently.
18. Server preparation, the terminal, jobs, metrics collection and Docker work through the bastion the same way as directly: the connection to the target goes over a `direct-tcpip` channel inside the connection to the bastion, the bastion receives no `exec` requests with the target's commands (a test on two fake servers).

**Tests:** `hostkey_test.go`, `bootstrap_test.go` (a fake SSH with a check of exact sequences of commands and files), `pool_test.go` (drops, delays, backoff on fake clocks), `rotation_test.go`, `delete_test.go`, `status_test.go`, `servers_api_test.go`; `testhost`: `bootstrap_real_test.go` (criterion 4). Tables: hosts (`example.com`, `1.2.3.4`, `::1`, `[::1]`, `http://x`, `a b`, 254 characters), ports (0, 1, 65535, 65536).

**Do not do:** chains of two or more bastions, Windows servers, entering the password of the `servox` user, managing `sshd_config` (those are the templates of slice 7), auto-discovery of servers on the network.

---

### Slice 5: scripts, variables, jobs

**Files:** `internal/sshx/{runwrap,shellquote}.go`, `internal/jobs/*`, `internal/store/{templates,variables,jobs}.go`, `internal/httpapi/handlers_{templates,variables,jobs}.go`, `web/src/routes/{run,jobs,templates,variables}`.

**What it does:** custom script templates with parameters, variables by scope, running scripts on one or several servers, a queue, an output stream, history, cancellation, idempotency.

**Acceptance criteria:**

1. Templates: CRUD (creation and editing by admin only), the validation of section 8 (slug, interpreter `bash` or `sh`, parameter descriptions, size, NUL), built-in templates are immutable (`template_builtin_readonly`), `copy` creates a custom template based on them.
2. `QuoteShell(s)` in single quotes with escaping: for any string without NUL, `printf %s <result>` under a real `bash` returns the original string (a property, including newlines, quotes, unicode, a leading hyphen, `$()`); a string with NUL is rejected with the code `<field>_invalid`.
3. The `exec` command sent to the server contains only constants of the `sshx` package; parameter values, variables and the script itself are passed through stdin or SFTP. A test feeds in canaries and checks all `exec` requests of the fake server.
4. The remote run wrapper: the script is uploaded to `/var/lib/servox/runs/<run_id>/script` (0700, owned by root or the run user), the run is detached (`setsid`), the exit code is written atomically to `exit_code`, the output to `out` and `err`, and the panel reads the stream. On a connection drop the run stays `running`; after reconnecting the panel reads `exit_code` and closes the run; no exit code file and no process: `unknown`. Run directories older than 7 days are removed by an hourly sweep, a repeated sweep is harmless. (CI: testhost)
5. Variables: names per the pattern of section 8, priority server, section, global; values are sealed, secret ones are not returned (`has_value`), are masked in output and audit, and are passed as `export` lines at the start of standard input, not in arguments and not in `ps`. Template parameters are passed the same way as variables `SERVOX_PARAM_<NAME_IN_CAPITALS>`; parameters of type `secret` behave like secret variables.
6. Job creation: the `Idempotency-Key` header is required (`idempotency_key_required`); the same key and body within 24 hours return the original job (200), the same key with a different body gives 409 `idempotency_conflict`.
7. Targets: explicit servers, section, tags, countries, status; the set is fixed as a snapshot at creation, an empty set gives `no_targets`. Unreachable servers are handled by `offline_policy` (`queue` with `queue_ttl_seconds` 86400 by default, or `skip`).
8. Mutual exclusion: two mutating runs on one server do not execute at the same time (a test counts simultaneous runs on a fake server); runs of templates with `read_only` do not take the mutex; the queue is in order of arrival; the global cap `SERVOX_JOBS_MAX_PARALLEL`.
9. Run state machine: only these transitions are valid: `queued` to `running`, `skipped`, `expired`, `cancelled`; `running` to `succeeded`, `failed`, `unknown`, `cancelled`, `rolled_back`; final states are immutable; `TransitionRun` is conditional and atomic.
10. Timeout: after `timeout_seconds` the process group on the server gets TERM, after 10 s KILL, the run is `failed` with `error_code=timeout`.
11. Cancellation: a waiting run becomes `cancelled` immediately, a running one is stopped on the server; if the server is unreachable, the result is `unknown`.
12. Output: in chunks into `job_output`, up to 4 MiB per run (beyond that `[output truncated]` and `output_truncated=1`), control and escape sequences are removed (except `\n` and `\t`), a `\r` without `\n` overwrites the current line (storage keeps the last state of the line, progress bars do not inflate the output), secret masking is performed before writing and before streaming.
13. Recovery: at startup `running` runs are reattached through the wrapper, `queued` ones continue the queue, unfinished jobs are completed.
14. Retention: jobs and runs are deleted after `retention.jobs_days`, output earlier (`retention.job_output_days`), in batches of 1000 rows, without blocking writes.
15. Permissions: an arbitrary script without a template requires the operator role when `permissions.operator_adhoc` is set (otherwise admin), templates by `min_role`, a viewer only reads.
16. The screens "Run" (choosing servers by filters, a template or own script, a parameter form, running), "History", "Snippets" (templates), a job page with streaming output for each server, retry, cancel; all states and mobile view. (CI: e2e)

**Tests:** `shellquote_test.go` (property and table), `runwrap_test.go`, `engine_test.go` (mutex, queue, state machine, recovery), `variables_test.go`, `output_test.go` (canaries, a secret split by a chunk boundary), `idempotency_test.go`, `templates_test.go`; `testhost`: `runwrap_real_test.go`. Tables: the axes of state transitions, the intersection of variable priorities.

**Do not do:** other interpreters, file transfer (an upload interface), interactive input into a script, Windows and PowerShell, wave-based rollout (slice 6).

---

### Slice 6: mass operations and safe rollouts

**Files:** `internal/jobs/{rollout,safeapply}.go`, an extension of `engine.go`, `web/src/routes/run` (rollout parameters).

**What it does:** controlled running on many servers: parallelism, canary, stop rules, dry-run, rollback, protection against losing access, confirmations, retry.

**Acceptance criteria:**

1. The rollout planner (a pure function): targets in ascending id order, canaries first, then the rest; deterministic; a case table (0, 1, N targets, a canary larger than the number of targets).
2. Parallelism: the number of simultaneously executing runs of a job does not exceed `parallelism` (1-50, 10 by default) and the global cap.
3. Canary: the first `canary_count` runs execute separately; if all succeed the job continues after `canary_wait_seconds` (60 by default) or waits for manual confirmation (`canary_confirm`, status `waiting_canary`, `POST /jobs/{id}/continue`); if any canary run fails, the rest get `skipped` with `error_code=canary_failed`.
4. The stop rule `stop_after_failures`: after K unsuccessful (`failed`, `unknown`) runs new ones do not start, the rest are `skipped` with `stop_rule`; `abort_running_on_stop` also stops the running ones; dangerous templates get K=1 by default.
5. The job's final status is computed by a table (`succeeded`, `failed`, `partial`, `cancelled`, `expired`) and verified on all combinations of run statuses.
6. Dry-run: if the template has `check_body`, it is run (without changes, like `read_only`); otherwise the job creates no runs and returns a plan (targets, the expanded script without secrets), status `dry_run`.
7. Rollback: with `rollback_on_failure`, `rollback_body` is run for runs with status `failed` (not `unknown`), the result is `rolled_back` or `failed` with `error_code=rollback_failed`; a template without a rollback is rejected with the code `rollback_unsupported`.
8. Protection against losing access (`safe_apply`): before the run the wrapper starts a timer `safe_apply_seconds` (30-900, 120 by default) on the server; after the script exits the panel opens a new connection, performs a check (login and `id`) and writes a confirmation file; if no confirmation arrives in time the timer runs `rollback_body` itself, and the run gets `rolled_back` with `error_code=auto_rollback`. A test on a fake server that stops accepting connections after the script. (CI: testhost)
9. Confirmation: a job on several servers, or with `dangerous` or `external_code`, without the `confirm` field (the typed phrase "number of servers" or the name; for a single server with `external_code`, `acknowledged: true` is enough) is rejected with `confirmation_required`; a dangerous job on more than 1 server also requires the step-up.
10. The template's `min_role` is checked on the server: an operator does not run templates meant for admin.
11. Unreachable servers under `queue`: the run starts when the server is back to `online`, and after `queue_ttl_seconds` it gets `expired`; under `skip` it is immediately `skipped` with `error_code=offline`.
12. Run retry (`POST /runs/{id}/retry`): allowed for `failed`, `unknown`, `expired`, `skipped`; for a template without `idempotent` it requires `force: true`, for `unknown` also a typed confirmation; it creates a new attempt (`attempt` plus one), the old one is kept; a double submit does not create two attempts (a retry key).
13. The "Run" screen: fields for parallelism, canary, stop, timeout, the policy for unreachable servers, dry-run, rollback; real-time progress per server, a summary with counters, a status filter, "retry failed"; dangerous actions through `ConfirmDialog` with phrase entry. (CI: e2e)

**Tests:** `rollout_test.go` (the planner, tables), `canary_test.go`, `stoprule_test.go`, `jobstatus_test.go` (the summary table), `safeapply_test.go`, `retry_test.go`, `confirm_test.go`; `testhost`: `safeapply_real_test.go`.

**Do not do:** approval by a second person, rollout by schedule windows (slice 13), automatic rollback of the whole job on the failure of one server.

---

### Slice 7: catalog of built-in templates

**Files:** `internal/catalog/loader.go`, `internal/catalog/templates/*.yaml`.

**What it does:** a set of ready-made templates embedded in the binary and synchronized into the `template` table at startup (idempotently). YAML format: `slug`, `title_key`, `description_key`, `category`, `interpreter`, `min_role`, `os_family`, flags, `params`, `body`, `check_body`, `rollback_body`, `timeout_seconds`. Scripts of templates with the flag I end with the marker line `SERVOX_CHANGED=0|1`.

The frozen list (flags: R read-only, D dangerous, S safe apply, I idempotent, P needs root, E external code from the internet):

| slug                               | category  | flags   | slug                        | category  | flags   |
| ---------------------------------- | --------- | ------- | --------------------------- | --------- | ------- |
| `sys-info`                         | system    | R       | `ufw-enable`                | firewall  | D S I P |
| `sys-update`                       | system    | P       | `ufw-allow`, `ufw-deny`     | firewall  | I P     |
| `sys-update-security`              | system    | P       | `ufw-status`                | firewall  | R       |
| `sys-reboot`                       | system    | D P     | `fail2ban-install`          | firewall  | I P     |
| `sys-reboot-if-required`           | system    | D P     | `fail2ban-status`           | firewall  | R       |
| `sys-autoremove`                   | system    | I P     | `service-status`            | services  | R       |
| `sys-unattended-upgrades-enable`   | system    | I P     | `service-restart`           | services  | P       |
| `sys-timezone-set`                 | system    | I P     | `service-enable`            | services  | I P     |
| `sys-ntp-enable`                   | system    | I P     | `service-logs`              | services  | R       |
| `sys-hostname-set`                 | system    | I P     | `docker-install`            | docker    | I P     |
| `sys-swap-create`                  | system    | I P     | `docker-prune`              | docker    | D P     |
| `sys-journal-vacuum`               | system    | I P     | `docker-log-limits`         | docker    | I P     |
| `sys-kernel-tuning`                | system    | S I P   | `net-ports`                 | network   | R       |
| `sys-ulimits`                      | system    | I P     | `net-dns-check`             | network   | R       |
| `disk-usage`                       | disks     | R       | `net-ping-test`             | network   | R       |
| `disk-cleanup`                     | disks     | I P     | `cron-list`                 | system    | R       |
| `user-add`                         | SSH       | I P     | `ssh-key-add`               | SSH       | I P     |
| `user-remove`                      | SSH       | D P     | `ssh-key-remove`            | SSH       | D I P   |
| `ssh-harden`                       | SSH       | D S I P | `ssh-port-change`           | SSH       | D S P   |

Server testers (category "Tests", the server card tab "Tests"; the analog of Multitest from the example). All have the flag `E`, without `P`: they run without privilege escalation. The commands are written in YAML exactly like this:

- `test-ip-region`, "IP Region" (timeout 600 s): `bash <(wget -qO- https://ipregion.vrnt.xyz)`
- `test-censorcheck-geoblock`, "Censorcheck: geoblock check" (900 s): `bash <(wget -qO- https://github.com/vernette/censorcheck/raw/master/censorcheck.sh) --mode geoblock`
- `test-censorcheck-dpi`, "Censorcheck for servers in Russia" (900 s): `bash <(wget -qO- https://github.com/vernette/censorcheck/raw/master/censorcheck.sh) --mode dpi`
- `test-iperf3-ru`, "Test to Russian iPerf3 servers" (900 s): `bash <(wget -qO- https://github.com/itdoginfo/russian-iperf3-servers/raw/main/speedtest.sh)`
- `test-yabs`, "YABS" (1800 s): `curl -sL yabs.sh | bash -s -- -4`
- `test-ip-check-place`, "Checking the server IP for blocks by foreign services" (900 s): `bash <(curl -Ls IP.Check.Place) -l en`
- `test-bench`, "Server parameters and speed to foreign providers" (1200 s): `wget -qO- bench.sh | bash`
- `test-ipquality`, "IPQuality" (900 s): `bash <(curl -Ls https://Check.Place) -EI`
- `test-sysbench-cpu`, "CPU test, to see roughly what share of the CPU you are given" (300 s): `sysbench cpu run --threads=1`. Parameters: `threads` (int, 1-64, 1 by default, substituted into the command through the environment value `SERVOX_PARAM_THREADS`), `install_missing` (bool, `false` by default): without `sysbench` and without this parameter the template finishes with exit code 127 and a clear message, with the parameter it installs the package via `apt` or `dnf` (requires the `sudo` mode, otherwise `privilege_required`).


**Acceptance criteria:**

1. The loader checks every YAML against a schema (required fields, enumeration values, parameters); a duplicate `slug` or an unknown field stops the test build.
2. Every template has title and description keys in the default-language dictionary (and in both languages after slice L).
3. Script bodies pass `shellcheck` without warnings. (CI: gate)
4. Templates with the flag I on a second run on a test host print `SERVOX_CHANGED=0` and exit with code 0. (CI: testhost)
5. Templates with the flag R do not change files in `/etc`, `/var/lib`, `/usr` (comparison of the file list and sums before and after). (CI: testhost)
6. Templates D and S have `rollback_body` and (for S) restore the state: `ssh-harden`, `ssh-port-change`, `ufw-enable` do not leave the server without a login when the check fails. (CI: testhost)
7. A template with a non-matching `os_family` is rejected with the code `os_unsupported` before running.
8. Parameters are validated against the description, values enter the script only as environment variables (criterion 3 of slice 5), no template substitutes them into the script text.
9. Synchronization is idempotent: a repeated start creates no duplicates, an updated built-in template raises `version`, user copies are not affected.
10. In the UI the catalog is available in the "Snippets" tab with categories and search, dangerous templates carry a warning.
11. The testers' commands match the lines above byte for byte (a test compares the YAML with a fixture). They can be changed only by editing the catalog.
12. The `external_code` flag: the UI warns that code is downloaded from the internet and executed on the server without verification; running requires confirmation (one server: `acknowledged: true`, several: a typed phrase, criterion 8 of slice 6); the run is written to audit together with the `slug`.
13. Testers run without sudo, with the timeouts from YAML, take the server's mutex (no `read_only`): two tests on one server do not run at the same time; the mass-run form defaults to `parallelism=2` so that network measurements are not distorted.
14. The testers' output with color and line redrawing (`\r`) is stored readable: colors removed, overwritten lines collapsed (a case table on fixtures of YABS and `bench.sh` output).
15. The "Tests" tab: a list of testers with descriptions, a "Run" button, the last result (status, time, collapsible output), run history; mobile view. (CI: e2e)
16. Every tester has been run at least once on a real server before the release. (manual)

**Tests:** `loader_test.go` (criteria 1, 2, 7-9), `catalog_testhost_test.go` (4-6, on Debian and Rocky containers), `shellcheck` in CI (3).

**Do not do:** templates for specific applications (Nextcloud and the like), installing panels and VPNs, Windows templates.

---

### Slice 8: terminal in the browser

**Files:** `internal/sshx/pty.go`, `internal/httpapi/ws.go`, `internal/store/terminal.go`, `web/src/lib/ui/Terminal.svelte`, the "Terminal" tab.

**What it does:** an interactive shell on the server through a WebSocket and an SSH PTY, several tabs, a session journal, optional output recording.

**Acceptance criteria:**

1. The WebSocket `GET /servers/{id}/terminal`: only the session cookie (tokens are not accepted), strict `Origin` check, the operator role when `permissions.operator_terminal` is set (otherwise admin), the server flag `terminal_enabled`. A violation gives 403 before the upgrade.
2. Protocol: binary frames of input and output, text control frames `{"type":"resize","cols":N,"rows":M}` (cols 20-500, rows 5-200), a frame of at most 64 KiB, any other format closes the connection with code 1003.
3. The PTY is requested with `TERM=xterm-256color`, the client's environment is not passed, the agent and X11 are not forwarded; a resize reaches the server.
4. Multibyte UTF-8 characters split by a frame boundary are not corrupted (a test that splits at every byte).
5. Back pressure: a slow client does not increase memory without bound (a buffer of at most 1 MiB per session, then closing with 1013); a flood of output is limited by the speed of reading from SSH.
6. Limits: up to 5 sessions per user and 10 per server, idle without input for `terminal.idle_minutes` closes the session with code 4408.
7. Closing on events: logout, user disabling, a role change below the allowed one, server deletion, key revocation close sessions within 5 s.
8. Audit: session opening and closing (user, server, duration, bytes); typed commands are not logged. With `terminal.recording` an output recording (asciicast v2 format) is written in chunks to `terminal_recording`, enabling the setting requires the step-up, viewing is for admin, retention `retention.terminal_rec_days`.
9. Output safety: xterm without clipboard and link addons, OSC 52 and page title change sequences have no effect, server output does not reach the DOM as HTML.
10. UI: session tabs (up to 5), fit to size, a key bar on mobile, font scale, copy and paste, 5000 lines of scrollback, reconnection by button (a new session), a screen reader mode, theme colors; opening from the server card and from the "SSH terminal" page. (CI: e2e)

**Tests:** `ws_test.go` (authorization, Origin, protocol, limits, pressure), `pty_test.go` (a fake SSH with a PTY), `utf8_test.go`, `terminal_audit_test.go`; e2e `terminal.spec.ts` (typing `echo hi`, resizing, ending the session).

**Do not do:** attaching to an existing session after a drop, file transfer through the terminal, a shared terminal for several users, recording input.

---

### Slice 9: monitoring

**Files:** `internal/monitor/*`, `internal/store/metrics.go`, `internal/httpapi/handlers_metrics.go`, `web/src/routes/servers` (the "Metrics" tab).

**What it does:** installs `node_exporter` on servers, collects all metrics through the SSH tunnel, computes derived values, stores history with rotation, shows charts, performs periodic checks (`host_check`).

**Acceptance criteria:**

1. `builtin_op exporter_install`: the `node_exporter` version and SHA-256 checksums for amd64 and arm64 are baked into the binary; the panel downloads the release through `netguard` into a cache (or takes it from an offline cache directory), verifies the sum, uploads it over SFTP to `/usr/local/bin`, creates a system user without a shell, a systemd unit with protections (`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`), listens only on `127.0.0.1:9100`, enables the default collectors and `systemd`, `processes`, `tcpstat`, starts it and checks `/metrics` locally. A repeat of the same version changes nothing; `exporter_update` and `exporter_remove` work; without systemd the code is `exporter_unsupported_init`. (CI: testhost)
2. Collection goes through an SSH `direct-tcpip` channel to `127.0.0.1:9100`, the port is not opened outward. Interval `monitor.scrape_interval_seconds` (60), at most 20 scrapes at once, timeout 10 s, the start of scrapes is spread across servers.
3. Parsing of the Prometheus text format (`expfmt`) is robust: the body is at most 20 MiB, at most 20000 series per server (extras are dropped with the flag `series_truncated`), broken lines are skipped, no panics.
4. All exporter series are collected. The latest full snapshot of each server is stored whole: `snapshot?match=<prefix>` returns all series ("all available metrics"), the catalog shows names, types and the applied retention policy.
5. The core indicators (formulas with test vectors): CPU busy, iowait, steal, load and load per core, memory (used, available), swap, disk by mount point (used %, free), inodes, disk input-output by device (bytes and busy), network by interface (speed, errors, drops), TCP established, uptime and boot time, clock offset, file descriptors, processes, temperature (maximum), number of failed systemd units, PSI pressure where available. A counter reset and overflow give a gap, not a negative value; the first scrape gives no rate.
6. Retention policies (`metric_policy`): a rule with a glob `match_name`, optional `match_labels`, the action `store` or `skip`, the resolution `raw` (collection step) or `5m` (rollup: average, minimum, maximum) and a period in days (empty: the default setting). Scope: global, section or server; the narrower scope wins, within a scope the rule with the smaller `position`. On first start the built-in rules `core` (the derived core indicators and their sources, `raw`) and `all-other` (`*`, `store`, `5m`, period `retention.metrics_other_days`) are created; they can be changed and disabled but not deleted. Core series cannot be disabled while an enabled alert rule (`metric_in_use`) or a derived indicator (`metric_policy_core_protected`) uses them. Writing is batched, rollup into `sample_5m`, raw data is kept for `retention.metrics_raw_hours`, core rollups for `retention.metrics_rollup_days`, cleanup in batches without blocking writes; a policy change applies to new data immediately.
7. `metrics/query`: the interval and step are validated, the choice of raw or rolled-up data is automatic, the response has at most 2000 points, data gaps are visible as breaks, not zeros (`no_data`).
8. `server_unreachable` (SSH does not connect) and `exporter_down` (SSH works, collection failed) are distinguished. A change of `boot_time` produces the event `server_rebooted`.
9. Periodic checks every `monitor.checks_interval_minutes`: the number of updates and security updates (apt or dnf), the reboot-needed flag; the result goes to `host_check`; without permissions or without a package manager the value is empty, errors do not multiply.
10. The fleet summary `GET /fleet/summary` (CPU, RAM, maximum disk, load, uptime, status) in one request for 100 servers takes at most 150 ms. (CI: load)
11. The "Metrics" tab: charts of CPU, memory, swap, load, disks, network, disk input-output, uptime, ranges (1 hour, 6 hours, 24 hours, 7 days, 30 days, custom), auto-refresh 30 s, a legend with toggling, the "All metrics" table with search, mobile view, theme colors, the states "no data" and "monitoring not installed" with an install button. (CI: e2e)
12. The preview `POST /metric-policies/preview`: for a rule and scope returns the number of matching series per server and an estimate of rows and gigabytes per day; the estimate matches the actual value within 20% on a fixture.
13. The size cap `monitor.max_db_gib` (10 by default): when exceeded, cleanup deletes the oldest rollups of non-core series, then the remaining rollups, raw core data is not touched; writing does not stop, a warning appears on the dashboard and in the log.
14. The server's "All metrics" screen: a table of all series (name, labels, type, last value, applied rule, resolution, period), search and filters, multi-select of series, bulk "Store", "Do not store", "Step", "Period", creating a rule from the selection for a server, a section or all servers, a rule editor with a volume preview; editing for admin, viewing for viewer. (CI: e2e)

**Tests:** `exporter_test.go`, `scrape_test.go`, `expfmt_test.go`, `core_test.go` (formula vectors, counter reset), `rollup_test.go`, `query_test.go`, `checks_test.go`, `summary_load_test.go`; `testhost`: `exporter_real_test.go`.

**Do not do:** Prometheus inside the panel, PromQL, an external metrics store, configurable dashboards, tracing.

---

### Slice 10: alerts and notifications

**Files:** `internal/alerts/*`, `internal/alerts/notify/*`, `internal/httpapi/handlers_alerts.go`, `web/src/routes/alerts`.

**What it does:** rules with configurable thresholds, an alert state machine, deduplication, the channels Telegram, Matrix, email, webhook, quiet hours, escalation, acknowledgement, silences, maintenance windows.

**Acceptance criteria:**

1. The rule kinds (`alert_rule.kind`) and their parameters are validated: `server_unreachable`; `exporter_down`; `host_key_changed`; `metric_threshold` (a metric from the catalog, operator, value, label); `disk_fill_prediction` (hours until full, mount point); `systemd_unit_failed` (a unit name pattern); `docker_container_down` (a name pattern, states `exited`, `dead`, `restarting`, `unhealthy`, `oom`); `reboot_required`; `pending_security_updates`; `tls_cert_expiry` (host, port, days); `tcp_port_closed` (host, port); `job_failed` (statuses `failed`, `unknown`); `key_rotation_failed`. All thresholds, durations, severity, repeats and the server selector are set in the rule.
2. On first start starter rules are created (editable and deletable): server unreachable 3 min (critical), exporter not responding 5 min (warning), CPU above 90% for 10 min (warning), load per core above 2 for 15 min (warning), memory used above 90% for 10 min (warning), swap above 50% for 15 min (warning), disk used above 85% (warning) and above 95% (critical), inodes above 90% (warning), disk filling in less than 24 hours (warning), failed systemd units 5 min (warning), a container not running 2 min (warning), host key changed (critical, immediately), clock offset above 5 s (warning), reboot needed for more than 7 days (info), security updates pending for more than 3 days (info), key rotation failure (warning), a job `failed` or `unknown` (info). There are no channels by default.
3. The alert state machine (a pure function with an external clock): inactive, pending (the condition is true), firing after `for_seconds` has elapsed, resolving after the inverse condition has held for `resolve_after_seconds` (flapping protection); a test table with fake clocks, including flapping and missing data (no data counts neither as recovery nor as firing).
4. Deduplication: one open alert per fingerprint; repeated evaluations do not create new ones; after resolving, a new firing creates a new alert.
5. Notifications go out on firing and on resolving and repeat after `repeat_seconds`; if 5 or more alerts of one rule fire within `group_window_seconds` (30), one summary notification with a list of servers goes out.
6. Channels: Telegram (bot token, chat id; MarkdownV2 escaping by a table of special characters), Matrix (server address, access token, room; the transaction identifier makes sending idempotent), email (SMTP, TLS or STARTTLS required without `allow_insecure`, a line break in the subject and addresses is rejected, the message is plain text), webhook (JSON of schema v1, headers `X-Servox-Timestamp` and `X-Servox-Signature: sha256=<HMAC>`, custom headers are sealed). All requests go through `netguard`, settings are sealed, `POST /channels/{id}/test` sends a test notification.
7. Delivery: a persistent `notification` queue, 5 attempts at intervals of 10 s, 30 s, 2 min, 10 min, 1 h, a channel failure does not block others, the final failure is visible in the UI and produces the event `notification_failed`.
8. A channel's quiet hours (days of the week, start, end, IANA time zone, crossing midnight, daylight saving transitions): notifications below `bypass_severity` (critical passes by default) are deferred and sent as one summary message when the window ends. A table with window boundaries and time changes.
9. Escalation: a policy of steps (`after_seconds`, channels); an unacknowledged alert moves to the next step; acknowledgement stops it, resolving cancels it; the state survives a restart.
10. Acknowledgement (`ack`), silences by selector (rule, server, tag, severity) for up to 30 days, a server maintenance window: alerts are recorded with `suppressed=1`, notifications do not go out, and when the window ends the open alerts with a current state send notifications.
11. `disk_fill_prediction`: linear regression over a 6-hour window, at least 30 minutes of data, a case table (growing, falling, flat, noise, insufficient data).
12. The notification text in the channel's language (ru or en): server name, rule, value and threshold, duration, a link to the panel (`SERVOX_BASE_URL`); user data is not interpreted as markup.
13. The "Alerts" screen: active, history with filters, rules (an editor with a preview of which servers it affects), channels with a test, escalations, silences; acknowledgement in one action, mobile view. (CI: e2e)

**Tests:** `state_test.go`, `dedup_test.go`, `grouping_test.go`, `quiet_test.go`, `escalation_test.go`, `predict_test.go`, `notify/*_test.go` (fake in-process HTTP and SMTP servers), `delivery_test.go`, `silence_test.go`, `starter_rules_test.go`.

**Do not do:** SMS and calls, acknowledgement by a button in Telegram, PagerDuty and Opsgenie, rules on logs, ML anomalies.

---

### Slice 11: Docker

**Files:** `internal/docker/*`, `internal/httpapi/handlers_docker.go`, `web/src/routes/servers` (the Docker tab).

**What it does:** reading and managing Docker on servers through the CLI over SSH, logs, compose, images, volumes, networks, events for alerts.

**Acceptance criteria:**

1. Docker detection (`docker version --format json`): no Docker, no permissions or a stopped daemon give separate states (`docker_absent`, `privilege_required`, `daemon_down`) without 500 errors; work goes through `sudo` or the `docker` group depending on the privilege mode.
2. The container list from `docker ps -a --format json`: line parsing is robust (unknown fields are ignored, lines with UTF-8 and without keys do not break it), `inspect` data (health, restart count, `OOMKilled`, start time) is fetched in batches of up to 50 containers per request.
3. Identifiers of containers, images, volumes, networks and compose projects are checked against the pattern `^[a-zA-Z0-9][a-zA-Z0-9_.:/@-]{0,255}$` and substituted only through `QuoteShell`; the command on the server is built from constants.
4. The statistics `docker stats --no-stream` on request, at most 100 containers.
5. Logs: a tail of up to 5000 lines and a follow mode over SSE with cancellation, a volume limit, masking of registered secrets, control sequences are removed.
6. Actions on containers (`start`, `stop`, `restart`, `pause`, `unpause`, `kill`, `rm`), compose (`ps`, `up -d`, `pull`, `restart`, `down`), images (`pull`, `prune` of dangling ones), `system prune`: executed as `docker_op` jobs with audit; `kill`, `rm`, `down`, `prune` require confirmation; operations are idempotent (a repeated `stop` of a stopped container succeeds).
7. Compose projects are determined by the labels `com.docker.compose.project` and `working_dir`; operations run in that directory, an inaccessible directory gives a clear error.
8. Events: a persistent `docker events --format json --filter type=container` per server, reconnection with a delay and resynchronization via `ps` after a drop; when events are unavailable a fallback poll every 60 s; the state in `docker_state` feeds alerts and automation.
9. A terminal inside a container: `docker exec -it <id>` through the PTY of slice 8, with an identifier check and a choice of `bash` or `sh`.
10. Images, volumes, networks, `docker system df`: reading; `prune` only after confirmation.
11. The Docker tab: a container table (name, image, state with an icon and text, ports, uptime, health), an actions menu with confirmation, a log viewer with search, a compose view, images, volumes, networks, mobile cards; the states "no Docker", "no permissions". (CI: e2e)

**Tests:** `parse_test.go` (output fixtures of different Docker versions), `ops_test.go` (exact commands on a fake SSH), `events_test.go` (drops, resynchronization), `logs_test.go`, `validate_id_test.go`; a trial run on a real Docker by hand.

**Do not do:** Swarm and Kubernetes, `docker login` and registry management, building images, the Docker SDK.

---

### Slice 12: Ansible

**Files:** `internal/ansible/*`, `internal/httpapi/handlers_ansible.go`, `web/src/routes/ansible`, an extension of `jobs` (`kind=ansible`).

**What it does:** Ansible projects (built-in and from git), an inventory from the panel, running playbooks in a sandbox, parsing the results per server.

**Acceptance criteria:**

1. Detection: `ansible-playbook` from `SERVOX_ANSIBLE_BIN` or PATH, the version is parsed; without it the UI shows "Ansible is unavailable" and how to install it (the `slim` image), and running answers `ansible_unavailable`.
2. `inline` projects: file CRUD with a path check (`AnsiblePath`: relative, no `..`, no symbolic links, allowed extensions, limits 1 MiB, 500 files, 5 MiB). `git` projects: a clone over `https` or `ssh` through `netguard`, a reference (branch, tag or commit), the deploy key is sealed, the git server's host key fingerprint is pinned, `core.hooksPath` is empty, submodules are off, a shallow clone.
3. The inventory is built from the panel in a temporary tmpfs directory (mode 0700): the host name from the server name (sanitized), `ansible_host`, `ansible_port`, `ansible_user`, `ansible_become` by privilege mode, `ansible_ssh_private_key_file` (a temporary 0600 file), the groups `group_<section>` and `tag_<tag>`, variables from the panel; secret variables go to `--extra-vars @file` (0600), not into the inventory. The host key check is strict: `known_hosts` is built from pinned fingerprints, `StrictHostKeyChecking=yes`, `IdentitiesOnly=yes`, the agent is off. Temporary files are deleted after the run and by a sweep at startup after a failure.
4. Running: the arguments are assembled as an array (no shell), the playbook path is checked to be inside the project, `--limit` comes from the selected servers, `--tags` and `--skip-tags` are checked against a pattern, `--check` and `--diff` by flags, extra variables as JSON; the process environment is cleaned down to a whitelist (PATH, LANG, `ANSIBLE_*` from the panel, `HOME` pointing to a temporary directory), the master key and the panel's settings are not in it.
5. Sandbox: when `bwrap` is available the process runs with read-only access to the system, write access to a temporary directory and the project directory, with no access to `SERVOX_DATA_DIR`, with `--die-with-parent`; modes `auto` (running without a sandbox with a warning in the run card and audit), `required` (without a sandbox the run is rejected with `ansible_sandbox_unavailable`), `off`.
6. Output goes as a stream through `Redactor` and control character cleaning (limit 16 MiB), the `PLAY RECAP` summary is parsed into runs per server: `failed>0` or `unreachable>0` give `failed` (with `error_code=unreachable` where needed), otherwise `succeeded`; `--check` is marked in the job.
7. Run timeout (1 hour by default, configurable), cancellation: SIGTERM to the process group, after 15 s SIGKILL, resource limits (`RLIMIT_CPU`, address space 1 GiB, number of processes); at most `ansible.sandbox_max_runs` at the same time.
8. Mutual exclusion: an Ansible run takes the mutexes of all target servers in ascending id order (no deadlocks) and competes on equal terms with the jobs of slice 5.
9. Vault: the project's password is sealed, passed through a temporary file, and absent from logs and audit.
10. Permissions: editing projects and running only for admin (the playbook executes on the panel host), reading for viewer and operator without secrets.
11. Screen: a list of projects, a file tree with `CodeEditor` (YAML), a run dialog (playbook, servers, `--check`, `--diff`, tags, variables), live output, a summary per server; the "unavailable" state. (CI: e2e)
12. Servers behind a bastion: `ansible_ssh_common_args` gets a `ProxyCommand` with `ssh -W %h:%p` through the bastion (a temporary 0600 bastion key, `known_hosts` from pinned fingerprints, `StrictHostKeyChecking=yes`, `IdentitiesOnly=yes`), checked on a fake bastion.

**Tests:** `inventory_test.go`, `paths_test.go`, `argv_test.go`, `env_test.go`, `recap_test.go`, `sandbox_test.go` (a fake `bwrap` and `ansible-playbook` as scripts), `git_test.go` (a local repository), `cleanup_test.go`; `testhost` and a real Ansible: `ansible_real_test.go` (CI: testhost).

**Do not do:** Ansible Galaxy and installing collections from the network, AWX and Tower, dynamic inventories of third-party providers, running on the panel host without a sandbox by default.

---

### Slice 13: automation

**Files:** `internal/automation/*`, `internal/httpapi/handlers_automation.go`, `web/src/routes/{schedules,automation,workflows}`.

**What it does:** schedules (cron), "event, action" rules, job chains, protection against loops and avalanches.

**Acceptance criteria:**

1. `Cron`: five fields, ranges, lists, steps, names of months and days, aliases `@hourly`, `@daily`, `@weekly`, `@monthly`, `@yearly`; a minimum interval of 1 minute; an invalid expression gives `cron_invalid`. The next run is computed in the schedule's time zone: a time skipped by a daylight saving transition fires at the first valid minute, an hour that repeats fires once; property: the next run is strictly later than the previous one.
2. Scheduler: `next_run_at` is stored, the state change `AdvanceSchedule` is atomic; after downtime `misfire_policy` `skip` skips what was missed, `run_once` runs it once; `concurrency` `skip_if_running` does not run while the previous run is still going. The job idempotency key `schedule:<id>:<moment>` prevents a double run across several restarts and races.
3. Triggers: `alert_firing`, `alert_resolved` (a filter by alert rules, severity and servers), `job_finished` (a filter by status and template), `server_online`, `server_offline`, `server_rebooted`, `host_key_changed`. An event is processed by a rule once (`event_seen`), delivery is at least once.
4. Actions: a job of any kind (`script`, `builtin_op`, `docker_op`, `ansible`), a chain, a notification to a channel. Parameters can reference event fields of the form `@{event.server_name}`, `@{event.alert_subject}`; an unknown field is rejected on save, the value at execution goes through the same parameter validation as a manual run.
5. Protection: a `cooldown_seconds` pause per (rule, server) pair (300 s by default), `max_runs_per_hour` per rule and server (3 by default), a chain depth of at most 5 (`depth`), a repeated firing of the same rule within one `trace_id` is blocked (the record `automation_loop_blocked`), the switch `automation.enabled`, a circuit breaker: 3 consecutive unsuccessful executions disable the rule and produce an event.
6. Chains: up to 20 steps of the kinds `job`, `notify`, `wait` (up to 3600 s); a step has `run_if` (`previous_succeeded`, `previous_failed`, `always`) and `on_failure` (`stop`, `continue`); a chain saves `current_step` and resumes after a restart; step idempotency keys `wf:<run_id>:<index>` prevent a double run of a step.
7. Authorship: automation runs write audit with `actor_type=automation` and the rule id; only admin can create and edit schedules, rules and chains; targets and templates are checked on save and on execution (a deleted template or server stops execution with a clear code).
8. `POST /schedules/{id}/run-now` creates an ordinary job, observing idempotency; a disabled schedule or rule runs nothing.
9. Screens: a schedule with `CronInput` and a preview of the next 5 runs, a "trigger, filter, action, protection" rule, a chain editor (an ordered list), run history; mobile view. (CI: e2e)

**Tests:** `cron_test.go` (tables, property, DST transitions for `Europe/Berlin` and `America/New_York`), `scheduler_test.go` (fake clocks, restarts), `triggers_test.go`, `guards_test.go`, `workflow_test.go` (resumption), `placeholders_test.go`.

**Do not do:** branches and loops in chains, external webhooks as triggers, human approval of steps, exclusion calendars.

---

### Slice 14: fleet overview

**Files:** `internal/httpapi/{sse,handlers_fleet}.go`, `web/src/routes/index`, search in `AppShell`.

**What it does:** the main fleet status dashboard, live updates, quick server search.

**Acceptance criteria:**

1. `GET /fleet/summary`: the number of servers by status, active alerts by severity, the top five by CPU, memory and disk, running and waiting jobs, recent failures, servers with an upcoming key rotation and a closed maintenance window; the values match the tables on a fixture.
2. `GET /events` (SSE): the events `server_status`, `alert`, `job`, `run`; `Last-Event-ID` resumes the stream from the buffer (the last 1000 events), when out of the buffer the client receives `resync` and re-reads the state; a role check on connection and on every send; events contain no secrets and no run output (output goes in a separate stream); closing the session closes the stream.
3. A subscriber limit of 100, 429 when exceeded; a heartbeat every 20 s; a slow client is disconnected without memory growth.
4. The dashboard: status cards, a list of active alerts with acknowledgement, top lists with mini charts, jobs, first-run hints ("add your first server"), live updates without a reload; a server grid with sections and countries as in the example.
5. Quick search (Ctrl+K and a button in the header): servers by name and address, keyboard navigation, case-insensitive results in NFC.
6. 100 servers render in the list and on the dashboard without freezing (at most 150 ms per data update, row-level diffing). (CI: e2e)
7. States of an empty fleet, of losing connection to the panel (a banner, automatic reconnection) and of a summary error.

**Tests:** `fleet_test.go`, `sse_test.go` (resumption, resync, role, limit, a slow client), e2e `dashboard.spec.ts`.

**Do not do:** configurable dashboards, world maps, summary history.

---

### Slice E: operational readiness

Slice E makes the product fit for continuous operation: it is not optional polish. The values come from the non-functional requirements table of section 1.

**What to build:** configuration checking at startup, logging, liveness and readiness checks, graceful shutdown, handling of storage failures, backup and restore, upgrade checking, performance measurements, resource limits, the panel's metrics, the product version.

**Acceptance criteria:**

1. The configuration is checked as a whole at startup: an invalid or missing value (port, address, paths, limits, master key, TLS and proxy mode) terminates the process with a clear message and a non-zero code, there is no half-started process; secret values are not printed in the message.
2. The log is structured (`slog`, level, UTC time, event, `request_id`). Startup, shutdown, errors and security events are written. Secrets, passwords, tokens, keys and values of secret variables do not reach the log: a test feeds canaries through all input paths and searches for them in the output.
3. `GET /healthz` answers success without touching data. `GET /readyz` checks the storage, the master key and the operation of the scheduler and the queue, and answers 503 on a failure.
4. Graceful shutdown: on SIGTERM new requests are not accepted, WebSockets are closed with code 1001, current requests finish within 30 s, the state of runs is saved (jobs on servers continue on their own thanks to the detached wrapper), the storage is closed, exit code 0; the next start reattaches to the running runs.
5. Storage failures (locked, no space, a corrupted file): the user sees a localizable 5xx error without internals, the process does not crash, the error is in the log, `readyz` answers 503, a corrupted file is not overwritten.
6. Backup: `servox backup --out <path>` makes a consistent copy of `main.db` through the SQLite online copy while the panel is running (metrics with `--with-metrics`), checks `PRAGMA integrity_check`, creates a file with mode 0600, does not overwrite an existing one, keeps the last `--keep` copies in a directory and does not touch foreign files. An empty or missing source: a clear error. The copy contains only sealed secrets, the master key is not part of it.
7. Restore: a copy placed as `main.db` opens, migrations do not break it, the schema version is unchanged, secrets decrypt with the same master key, sessions and tokens work according to their expiry.
8. Upgrade: storage created by the previous release (a fixture in the tests) opens with the current version without data loss. A migration that changes data makes a copy `main.db.pre-v<N>` before itself.
9. Performance on the reference environment with 100 servers and a history of 1000 runs per day: the server list and the summary at most 150 ms (p95), other API operations without SSH at most 200 ms (p95), a 24-hour metrics query at most 300 ms (p95), the metrics collection cycle across 100 servers fits within 20 s, RSS at most 512 MiB. The threshold is recorded in the test. (CI: load)
10. Concurrency: 100 persistent SSH connections, 50 simultaneous runs, 20 clients with SSE and 10 terminals work without errors and without data loss; after the test there is no leak of goroutines and connections. (CI: load)
11. Resources: server timeouts (reading headers 10 s, idle 120 s), body limit, per-IP request rate limit (20 per second, burst 40, behind a proxy `X-Forwarded-For` only from `SERVOX_TRUSTED_PROXIES`), SSE and WebSocket limits, minimum free disk space (less than 100 MiB gives a warning in the log and on the dashboard).
12. The product and schema versions are available (`servox version`, `GET /version`) and are written to the log at startup.
13. `GET /metrics` (only a `Bearer` token of the viewer role or higher) serves the panel's metrics in Prometheus format: version, job queue, runs by status, the SSH pool (connections, errors), scrape durations, database size, alert cycle time.
14. Cleanup by retention periods (`retention.*`) runs on a schedule in batches of 1000 rows, without blocking writes, and covers all tables with history (jobs, output, alerts, notifications, audit with an anchor, metrics, terminal recordings, sessions, login attempts, `event_seen`).
15. Resource limits of child processes: `ansible-playbook`, `git`, `bwrap` run with the limits and timeouts of slice 12, no hung processes remain after the panel stops. (CI: testhost)

**Tests:** one file per area (`config`, `logging`, `health`, `shutdown`, `faults`, `backup`, `upgrade`, `load`, `retention`, `panelmetrics`). Failures are created by substitution (an inaccessible path, a locked storage), not by breaking the environment.

**Do not do:** a backup schedule inside the application (the README has an example for a systemd timer), encryption of copies, sending copies to the cloud, distributed tracing, high availability (several panel instances).

---

### Slice D: documentation in the source language

The slice does not change product code.

**Files:** README, CONTRIBUTING, SECURITY, CHANGELOG, LICENSE, issue and pull request templates (English only).

**What it does:**

- README: description, features, quick start (Docker and a binary with systemd), a table of all environment variables and flags, the sections "First run" (the setup token, creating the administrator, 2FA), "Master key and how to store it" (generation, permissions, systemd credentials, a backup kept apart from the data), "Safe publication" (TLS, a Caddy and nginx reverse proxy, VPN or WireGuard, limits), "Security" (the threat model in plain words, Ansible limitations and the sandbox, roles), "Adding a server" (password or key, fingerprint, what the panel changes on the server and how to undo it), monitoring and alerts, backup and restore, upgrading, development, tests, contributing. Structure per the guides in section 11.
- CONTRIBUTING: how to run `gate`, the commit format, how to add a dictionary key, how to add a catalog template, how to add a test. SECURITY: how to report a vulnerability, supported versions. CHANGELOG: the Keep a Changelog format, SemVer versions, every schema migration is marked and accompanied by advice to make a backup.

**Acceptance criteria:**

1. The documents exist and contain the sections from the list above.
2. Every environment variable and flag that the code reads is described in the README, and vice versa. A test compares the lists.
3. The README quick start works on a clean copy of the repository (Docker and the binary). (manual)
4. Links in the documents work. (CI: links)
5. SECURITY names the channel for privately reporting a vulnerability and the supported versions, the README warns about publishing without TLS and about keeping the master key next to the data.

**Do not do:** translations (slice L), a documentation site, videos.

---

### Slice L: localization

The slice enables all languages from the parameter table (ru, en) and translates the product and documents. Before it the product has one language, after it both.

**What to build:**

- Enable the languages: the `LOCALES` list, `parseLocale`, an English dictionary for the SPA and the server, translation of `tech.md` and the documents of slice D (done by the session executor, from the keys of the default language).
- Language selection: the cookie `servox_locale` before login, the profile field `locale` after login, a switcher in the header and in the profile.
- Pluralization: keys with the suffixes `.one`, `.few`, `.many`, `.other` for ru and `.one`, `.other` for en, form selection rules via `Intl.PluralRules` in the SPA and a rules table in `internal/i18n` on the server.
- Layout fixes for the longest strings, names and descriptions of built-in templates in both languages, notification texts.
- The owner changes the line in the header of `tech.md` to `Localization: enabled` and raises the version.

**Acceptance criteria:**

1. `parseLocale`: a cookie with a valid value takes precedence over the header, an invalid cookie is ignored, `Accept-Language` is parsed by `q` weights, `q=0` excludes a language, regional variants collapse to the language (`ru-RU` to `ru`, `en-GB` to `en`), an empty value, `*` and garbage give the default language.
2. The dictionaries of both languages (SPA and server): identical sets of keys and placeholders, values are non-empty, for every counter key there are all the forms the language needs.
3. Language selection: a valid value writes the cookie with the attributes of section 18 and is saved in the profile, a value outside the list gives 400 without a state change.
4. UI texts, validation errors, error pages, notifications (by `channel.locale`), template names, dates and numbers are output in the selected language, the document's language attribute matches it, fragments in another language are marked with `lang`.
5. The accessibility check (axe) on all pages of the route list in both languages and both themes, at a width of 320 px there is no horizontal scrolling of the page (the terminal and wide tables scroll inside their own container). (CI: e2e)
6. The language switcher: each language's button has its own `lang` attribute, the current language is marked, the choice applies without a page reload.
7. The main scenario (login, adding a server, running a job, an alert) works in each language. (CI: e2e)
8. `docs` in the `enabled` mode is green for `tech.md`, README, CONTRIBUTING, SECURITY, CHANGELOG and their translations. (CI: gate)
9. The translations are proofread by a native speaker or the owner. (manual)
10. `tech.md` says `Localization: enabled`, the version is raised. (CI: gate)

**Do not do:** translating user data, languages beyond the list, loading dictionaries over the network, translating script output and the audit log.

---

### Slice R: release and acceptance

The slice does not change product code except for the version number.

**What to build:** the release pipeline per section 20, the `Dockerfile` (targets `full` and `slim`), the unit `deploy/servox.service`, deploy and rollback instructions in the README, a release candidate and an acceptance run.

**Acceptance criteria:**

1. All slices are closed, the main branch is green for `gate-full`, `audit`, `secrets`, `mut`. (CI: gate)
2. A release by tag creates linux amd64 and arm64 binaries, archives, a checksum file, a signature of the sums (cosign, keyless, via GitHub OIDC) and release notes from the CHANGELOG; `full` and `slim` images for two architectures with SBOM and provenance. (CI: release)
3. The version in the manifest, the top CHANGELOG entry and the tag match, otherwise the release fails. (CI: release)
4. The container runs as non-root (uid 10001), a read-only root file system with writes to `/data` and tmpfs, answers `HEALTHCHECK` through `servox healthcheck`, data in the volume survives a restart and an image update; the `full` image contains `ansible-playbook` and `bwrap`. (CI: release)
5. The systemd unit contains `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/servox`, `PrivateTmp=yes`, `LoadCredential=master_key:/etc/servox/master.key`, a restriction of address families and an empty capability set; the `systemd-analyze security` score is no worse than 2.5. (manual)
6. An upgrade from the previous release has been checked on a copy of real data. (manual)
7. The release candidate ran for 14 days on the owner's own fleet (at least 3 servers) without blocking defects. (manual)
8. The security review against the table of section 18 has been done, `audit` and `secrets` are clean, an outside look at adding a server, key storage and permissions per the matrix. (manual)
9. Main branch protection is enabled, private vulnerability reporting is enabled. (manual)
10. The deploy was performed per the README instructions, the rollback (the previous version plus a backup) was checked. (manual)

**Do not do:** new features, automatic deploy without the owner, publishing to third-party registries not mentioned in section 1 (except the image registry and the GitHub releases page).

---
## 16. Review after every slice

An independent reviewer reads `tech.md`, the diff and the verification evidence, not the author's reasoning history. For staged delivery, inspect `gate-stage THROUGH=<reviewed-stage>`, any explicitly scoped checks and the required CI jobs. For whole-product acceptance, inspect the strict `gate-full` result. Report missing future criteria as pending, not passed; report an unverified subset as partial. The task is to find problems, not praise the change.

Checklist:

1. Queries and work with the storage driver only in the data layer. They are not in screens and handlers.
2. Field names match section 4, no variants (`created_at` versus `createdAt`, `content` versus `body`).
3. There are no storage queries in a loop.
4. There is no handling of errors that cannot happen. Real failures are handled where slice E covers them.
5. Tests check the criteria and do not repeat the implementation. Every criterion with a rejection has a test for the rejection. When one condition in the implementation is broken at random, at least one test turns red. Assertions are concrete (comparison with an expected value), not "the value exists".
6. UI primitives are used, with no hand-rolled elements instead of them.
7. There is no dead code: unused exports, components, dictionary keys, styles. There are no stubs, `TODO`, `FIXME` or commented-out code.
8. No files, abstractions or dependencies beyond sections 2 and 3 have appeared.
9. Security (section 18): no output of unescaped user text; queries are parameterized; redirects only through `safeRedirect`; cookies only through the common attributes function; values from cookies and forms pass a whitelist; user data does not enter response headers, the log and error messages.
10. Multilingualism (section 17): no visible strings outside the dictionary; dates and numbers go through locale facilities; fragments in another language are marked.
11. Accessibility (section 19), if there is a UI: labels are meaningful, the focus order matches the reading order, state is not conveyed by color alone, the page has a document title and a single `<h1>`. The states "loading", "empty", "error", "success" are handled where they are possible.
12. The trace names no missing required test within the declared completed-stage boundary; any delivered subset has its own evidence. The unqualified `criteria` must name no missing required test for whole-product acceptance. Coverage and mutation protections have not dropped.
13. Coverage exceptions are justified by a comment.
14. Any remote command is built only from `sshx` constants, data goes through stdin, SFTP or the script's environment, values inside prepared commands go through `QuoteShell`.
15. Secrets (passwords, keys, tokens, values of secret variables) do not reach the log, job output, audit, API responses and error messages, and there is a canary in the test.
16. Every mutating handler checks the role and, where needed, the step-up, writes audit, and is idempotent (a target state or `Idempotency-Key`).
17. Any new outbound network operation goes through `netguard`, any new record with history is included in cleanup by retention periods.

Finding format: `blocker|follow-up`, `file:line`, what is broken, why.

- A `blocker` is fixed and its applicable gate is re-run. A completed stage requires green final-head CI for its full declared scope; whole-product readiness still requires the strict all-stage checks.
- A `follow-up` is a problem outside the slice. The reviewer lists it in the report, the author does not fix it. The owner decides whether to schedule it. This way the surgical changes of section 14 are not violated.
- A bug found gets a `BUG-<n>` regression test (section 9).


---

## 17. Multilingualism

The languages come from the parameter table. One of them is the default language. Translation into the others is done in slice L, before the release. The mode is recorded in the header of `tech.md` as the line `Localization: deferred` or `Localization: enabled` (the Russian source uses its own words for these two values).

Product, from the first slice:

- Every string visible to the user is taken from the default-language dictionary: texts, labels of controls, document titles, texts of empty states, validation errors. There are no literals in code and markup.
- The dictionary is typed: the set of keys is checked by the compiler or a test. Placeholders `{name}`. A validation error key is built as `error.<code>` (section 8).
- The translation function receives the language as a parameter. The request's language is determined at the entry of the interface layer and passed on; there is no global "current language".
- Dates and numbers are formatted by the locale facility (`Intl` in the SPA, the standard library on the server). In the UI dates are shown in the user's time zone (the `timezone` field); in the API, log and audit always UTC ISO 8601.
- User data is not translated.
- The document's language is specified in an attribute or header of the output format.

Product, in slice L:

- Language selection: the cookie `servox_locale` (after login the profile's `locale` field), then `Accept-Language`, then the default language. For the CLI: a flag, an environment variable, a system setting.
- Dictionaries of the other languages are declared against the same set of keys: a missing key breaks the check.
- The font stack contains fonts of the needed alphabets (Cyrillic and Latin, a separate monospace stack for the terminal). The layout does not break on the longest variant of a string, the 320 px width check runs in `e2e`.
- Counters and plurals (servers, jobs, alerts): keys with the suffixes `.one`, `.few`, `.many`, `.other`, the form is chosen by `Intl.PluralRules` in the SPA and a rules table in `internal/i18n` on the server.

Documents:

- List: `tech.md`, README, CONTRIBUTING, SECURITY, CHANGELOG. Exceptions: `LICENSE` (the English original) and templates in `.github/` (English only).
- The file without a suffix is the source. For `tech.md` the source is in the language from the parameter table, for the others it is English. Translations sit next to it: `NAME.<language>.md`.
- The first line of a translation: `<!-- i18n-source: NAME.md sha256:<12 hex> -->`. The hash is the first 12 characters of the SHA-256 of the source with `\r\n` replaced by `\n`. The source changed: the translation is updated and the hash recomputed, otherwise `docs` is red.
- `docs` in the `enabled` mode checks the structure: levels and order of headings, the number of code blocks, for `tech.md` the version line. Code blocks, commands, names of files, variables and cookies are not translated. In the `deferred` mode only placeholders and the presence of sources are checked.
- The session executor translates in slice L. Before the release a native speaker or the owner proofreads the translations.
- Translations of `tech.md` are read by humans; the executor reads only `tech.md`.


---

## 18. Security

Threat model.

**What we protect.** The panel's private SSH keys and first-login passwords (compromise equals root access to the fleet), the master key, secrets in storage (channel tokens, OIDC secrets, vault passwords, secret variables), accounts, sessions and API tokens, the integrity of the audit log, the availability of managed servers (the panel must not lock itself or the operator out).

**Who attacks and from where.**

- An external attacker against a publicly reachable panel: password guessing, 2FA bypass, XSS, CSRF, cross-site WebSocket, SSRF through channel, OIDC and git URLs, SQL and shell injection, token enumeration.
- A malicious or compromised operator: role escalation, hidden actions, exfiltration of secrets, running destructive commands on the whole fleet.
- A compromised managed server: output with escape sequences and huge volumes, host key substitution, an attempt to use the tunnel or the panel's connection against it.
- A local user on the panel host and whoever obtained the data file or a backup.
- The supply chain: Go and npm dependencies, images, CI actions.
- An attacker with the right to run a playbook: the playbook executes on the panel host.

**What is outside the model.** Root on the panel host while it runs (secrets in memory), physical access, compromise of the DNS provider and TLS certificates (TLS is terminated by the built-in server or a reverse proxy, HSTS is set by the proxy), attacks on the SSH protocol itself and on the servers' kernel, the impossibility of guaranteeing that an operator's script is harmless (protection: roles, confirmations, audit, rollback).

Universal and specific measures. The "where verified" column refers to the slices of section 15.

| threat                                                    | measure                                                                                                                                                           | where verified   |
| --------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------- |
| XSS via server output, names, logs                        | Svelte escapes output, `{@html}`, `innerHTML`, `eval` are forbidden by the linter, CSP `script-src 'self'`, terminal and log output is rendered as text           | 0A, 8, 11        |
| Injection into storage queries                            | parameterized queries, concatenation forbidden by the linter                                                                                                       | 0A               |
| Injection into shell commands on servers                  | the `exec` command line only from `sshx` constants, data via stdin, SFTP and the environment, `QuoteShell` for values inside prepared commands (Docker), `argv` without a shell for `ansible-playbook` | 5, 11, 12   |
| CSRF                                                      | the session cookie `SameSite=Strict`, the required header `X-Servox-Request`, an `Origin` check, mutations only by non-GET                                         | 0A, 2            |
| Cross-site WebSocket                                      | upgrade only by the session cookie and with an `Origin` check, no tokens in the URL                                                                                | 8                |
| Password and 2FA code guessing                            | argon2id, staged lockout, per-IP limit, identical responses, a TOTP step accepted once, a limit on second-step attempts                                            | 2                |
| Takeover of a freshly deployed panel                      | the first administrator is created only by a one-time token from the log                                                                                           | 2                |
| Theft of the data file or a copy                          | secrets sealed with XChaCha20-Poly1305, the master key separate (a 0600 file, systemd credentials), not part of the copy                                           | 1, E             |
| Theft of a session or a token                             | only hashes in the database, `HttpOnly`, a short idle timeout, termination on password change, tokens with an expiry and a CIDR list, the step-up for dangerous actions | 2, 3          |
| Server impersonation (MITM) and key change                | TOFU with fingerprint pinning, a mismatch drops the connection before authentication, accepting a new one needs the step-up and audit                              | 4                |
| Compromise of a bastion (ProxyJump)                       | the feature is off by default; traffic to the target is encrypted end to end by SSH, the bastion sees only the `direct-tcpip` channel; the target's host key is pinned independently, the key for the bastion and the target differ | 4 |
| Code from the internet in tester templates                | the `external_code` flag, running without sudo, confirmation, an audit record, the commands are fixed in the catalog                                               | 7                |
| Leak of a server's private key                            | each server has its own key, sealed, never printed, only the public key with restrictions goes to the server, rotation on a schedule                               | 1, 4             |
| Losing access to a server because of a dangerous operation | `safe_apply` with an auto-rollback timer, canary, the stop rule, confirmations, dry-run                                                                           | 6                |
| A mass outage from one wrong step                         | parallelism, canary, `stop_after_failures`, roles, typing a confirmation phrase                                                                                    | 6                |
| A malicious operator                                      | the permission matrix, re-confirmation, an audit log with a hash chain, a terminal session report, output recording by setting                                     | 2, 3, 8          |
| SSRF via channels, OIDC, git, exporter download           | all outbound requests go through `netguard`: a ban on loopback, link-local, metadata, private networks (by setting), DNS rebinding protection, limits              | 3, 9, 10, 12     |
| Attack through server output (escapes, volume)            | cleaning of control characters, a 4 MiB limit per run, back pressure, xterm without dangerous addons                                                               | 5, 8             |
| An operator's code on the panel host (Ansible)            | admin only, the `bwrap` sandbox, a cleaned environment, `PR_SET_DUMPABLE=0`, processes without access to the data directory                                         | 1, 12            |
| Leak of secrets into the log, output and audit            | the `Secret` type, an output masker, tests with canaries                                                                                                           | 1, 3, 5, E       |
| Large requests and resource exhaustion                    | body limit, field limits, timeouts, rate limit, SSE, WebSocket and session limits                                                                                  | 0A, E            |
| Open redirect                                             | the return address only through `safeRedirect`                                                                                                                     | 0A               |
| Injection into markup via cookies and parameters          | values from whitelists are checked on input                                                                                                                        | 0A, L            |
| Clickjacking, MIME sniffing, Referer leak                 | the headers below                                                                                                                                                  | 0A               |
| Leak of internals in errors                               | error pages without stacks and paths, error codes instead of texts                                                                                                 | 0A, E            |
| Vulnerable dependencies                                   | `audit` in CI and on a schedule, automatic dependency updates                                                                                                      | CI               |
| Secrets in the repository                                 | `secrets` in CI, environment files with secrets in `.gitignore`                                                                                                    | CI               |
| Compromise of the pipeline and artifacts                  | CI actions pinned by SHA, minimal token permissions, cosign signature of sums, SBOM and provenance of images                                                        | R                |
| Container                                                 | runs as non-root, data in a volume, a read-only root file system                                                                                                   | R                |

Rules for working with SSH and secrets (contract):

- The user on servers: `SERVOX_SERVICE_USER` (`servox` by default), the password is locked, login only by key. Modes `sudo` (default, `NOPASSWD` via `/etc/sudoers.d/90-servox`, a `visudo -cf` check), `root` (not recommended, a warning in the UI), `none` (read-only, mutating templates are rejected with `privilege_required`).
- The line in `authorized_keys`: `no-agent-forwarding,no-X11-forwarding` and the comment `servox:<id>`; no agent forwarding, X11, `-A`.
- First login: the password or key lives only in the request's memory and is zeroed; the panel does not change `sshd_config` (that is the job of the `ssh-harden` and `ssh-port-change` templates with `safe_apply`).
- Master key: 32 bytes; the source in order: `$CREDENTIALS_DIRECTORY/master_key`, `SERVOX_MASTER_KEY_FILE`, `SERVOX_MASTER_KEY`; a check string in `meta`; `PR_SET_DUMPABLE=0`.
- One sealing per secret, format `v1:<base64>`, AAD = purpose and record id.
- Secrets do not reach the log, output, audit and API responses; the value of a secret variable cannot be read through the API after it is written.
- The first administrator's setup token: 128 bits, written to the log once when the database is empty, invalidated after use.

Response headers (the application sets them on all responses, including SPA static files, the API and 404):

```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; connect-src 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
X-Frame-Options: DENY
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()
```

`'unsafe-inline'` in `style-src` is allowed only if the framework outputs `style` attributes in markup; the reason is recorded in a config comment. HSTS is added by the proxy.

Differences of Servox from the template: the CSP contains `connect-src 'self'` (SSE and WebSocket to the same address, the `ws` or `wss` scheme is derived from `SERVOX_BASE_URL`; in Safari the `wss` address is added explicitly where needed); xterm.js and uPlot use the CSSOM rather than `style` attributes in markup, so `style-src 'self'` stays without `'unsafe-inline'`; if the build requires an exception, the reason is recorded in a config comment. The `Cache-Control: no-store` header is set on all API responses.

Cookies (names, attributes and lifetimes: contract). The attributes are assembled by one function. `Secure` is set only for the `https` scheme (on `http` on a local network the browser will not store a cookie with `Secure`). Under `https` the prefix `__Host-` is added to the name (path `/`, no `Domain`).

| cookie           | purpose                                 | attributes                                                            | lifetime                                        |
| ---------------- | --------------------------------------- | --------------------------------------------------------------------- | ----------------------------------------------- |
| `servox_session` | session                                 | `HttpOnly`, `SameSite=Strict`, `path=/`                               | session, the server limits it by settings       |
| `servox_pre`     | intermediate state after the password   | `HttpOnly`, `SameSite=Strict`, `path=/api/v1/auth`                    | 5 minutes                                       |
| `servox_oidc`    | `state`, `nonce`, PKCE during OIDC login | `HttpOnly`, `SameSite=Lax` (needed on return from the provider), `path=/api/v1/auth/oidc` | 10 minutes                      |
| `servox_locale`  | language before login and for error pages | `HttpOnly`, `SameSite=Lax`, `path=/`                                | one year                                        |

`Strict` on the session works for the SPA: the first navigation via a link from a notification receives static files without the cookie, and all API requests after loading carry it. The value of `servox_locale` is written only from a whitelist. The theme and the terminal font size are stored in `localStorage` as settings (there are no tokens or secrets there, and the linter forbids writing them).

CSRF protection for cookie sessions: all mutating requests (POST, PUT, PATCH, DELETE) require the header `X-Servox-Request: 1` (a request with such a header from a foreign origin is impossible without a permissive CORS, and the panel does not enable CORS) and `Origin` matching `SERVOX_BASE_URL` or `Host`; a mismatch gives 403. Requests with a `Bearer` token do not use cookies and need no CSRF check.

`safeRedirect(target, fallback = '/')` returns a path inside the site:

- `fallback` if `target` is not a string, is empty, is longer than 2048 characters, contains control characters or a backslash, does not start with `/` or starts with `//`;
- otherwise the value is parsed against a dummy origin; if the origin changed, the result is `fallback`, otherwise `path + query` without the fragment.

Authentication. Yes, filled in.

- Login method: login and password plus a second factor (TOTP or a recovery code); optional login via OIDC; API tokens for automation. Passwords are stored only as `argon2id` (memory 64 MiB, 3 passes, 2 threads, 16-byte salt, 32-byte hash, a PHC string), the parameters are reviewed against OWASP recommendations, the hash is recomputed on login.
- Session: a 256-bit identifier, SHA-256 in the database, the cookie per the table above, idle `session.idle_minutes` (60), absolute lifetime `session.absolute_hours` (12), logout invalidates the session on the server, a password change and disabling a user reset sessions.
- Brute force: 5 failures in a row lock the account for 15 minutes (levels double up to 24 hours), a limit of 10 attempts a minute per IP, an identical response to a wrong login, a wrong password and a locked account.
- Re-confirmation (step-up): password and 2FA code, a 5-minute window. Required for: deleting a server, accepting a new host key, rotating the keys of all servers, creating, deleting, changing the role of and resetting 2FA for users, creating a token with the operator role or higher, changing security and OIDC settings, enabling terminal recording, a dangerous job on more than one server.
- Application secrets: only from the environment or a file and the platform's secret store, they are not in the repository or the log, they are sealed in the data.
- Audit log: login, logout, lockout, changes of rights and passwords, step-up, all mutating actions, access denials, accepting a host key, terminal sessions; UTC time, the subject's identifier, a hash chain.

The permission matrix (a frozen contract of section 4; checked on the server in every handler, a hidden button does not count as protection):

| action                                                                                     | viewer | operator | admin |
| ------------------------------------------------------------------------------------------ | :----: | :------: | :---: |
| viewing servers, groups, metrics, alerts, jobs and their output, templates, schedules, Docker | yes | yes      | yes   |
| acknowledging alerts, silences, maintenance window                                         | no     | yes      | yes   |
| running templates (per the template's `min_role`)                                          | no     | yes      | yes   |
| an arbitrary script and the terminal                                                       | no     | per the settings `permissions.operator_adhoc` and `permissions.operator_terminal` | yes |
| Docker actions, cancelling and retrying one's own jobs                                     | no     | yes      | yes   |
| cancelling and retrying any jobs                                                           | no     | no       | yes   |
| adding, editing and deleting servers, groups, keys, host key, bastions                     | no     | no       | yes   |
| own templates, variables (including secret ones)                                           | no     | no       | yes   |
| alert rules, channels, escalations, metric retention policies                              | no     | no       | yes   |
| schedules, chains, automation rules                                                        | no     | no       | yes   |
| Ansible projects (editing and running)                                                     | read   | read     | yes   |
| users, roles, settings, SSO, audit log, terminal recordings                                | no     | no       | yes   |
| own profile, password, 2FA, sessions                                                       | yes    | yes      | yes   |
| own API tokens (role not higher than one's own)                                            | viewer token only | yes | yes |

The panel's outbound requests (webhook, Telegram, Matrix, OIDC, git, downloading `node_exporter`, TLS checks) go only through `netguard`. SSH to servers is a separate circuit with its own list of forbidden addresses `ssh.deny_cidrs`. The currently supported SSH operations are the explicit public-key inspection and pin proof, one-time authentication verification without a channel, and the separately enabled one-time read-only structured facts operation described in section 7. The exact startup allowlists and current deny list remain mandatory; no remote state changes, arbitrary commands, forwarding, managed or periodic connections are supported.

Linter rules (exact settings in `.golangci.yml` and the ESLint config):

- a ban on `fmt.Sprintf` and concatenation in storage queries (`gosec` G201, G202), use of `database/sql` and the driver outside `internal/store`;
- a ban on string concatenation and formatting in shell calls; `os/exec` only in `internal/ansible` and `scripts/`; `x/crypto/ssh` only in `internal/sshx`, calls of `Session.Run`, `Start`, `Output`, `CombinedOutput` only inside `sshx`;
- a ban on an `net/http` client outside `internal/netguard`;
- a ban on `math/rand` in security code (`gosec` G404), `md5` and `sha1` except for TOTP with an explanatory comment;
- a ban on `{@html}`, `innerHTML`, `eval`, `new Function`, `document.write` in the SPA, a ban on writing tokens and secrets to `localStorage` and `sessionStorage`;
- a ban on `skip`, `only` and equivalents in tests;
- a ban on `TODO`, `FIXME` and "not implemented" stubs.

---

## 19. Accessibility and usability

### If the product has a UI

Goal: WCAG 2.2 AA.

Markup:

- One `<h1>` per page, the document's language, a unique document title from the dictionary.
- Landmarks: header, navigation with a label from the dictionary, main content. The link of the current section gets `aria-current="page"`.
- Fields and errors per section 6. Confirmation of destructive actions does not use browser dialogs (`confirm`), it is built from `ConfirmDialog`.
- The focus order matches the reading order, a focus indicator is visible.
- Text contrast 4.5:1, of interface elements 3:1, in each theme.
- The hit area is at least 24 by 24 CSS pixels. Information is not conveyed by color alone.
- Zoom up to 200% and a width of 320 px without loss of content and without horizontal scrolling of the page (the terminal and wide tables scroll inside their own container).
- Terminal: a screen reader mode (output in a live region, input in an ordinary field), the key bar on mobile is at least 24 by 24 CSS pixels, focus does not get stuck in the terminal (exit with Esc, then Tab).
- Live updates (`aria-live`) do not interrupt input: notifications are polite, urgent ones only for critical alerts.

Checks:

- `types` turns the template compiler's accessibility warnings into errors.
- `e2e`: axe with the tags `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`, `wcag22aa` on every page of the route list, in each theme and language. There are no violations. A slice that adds a page or a state adds them to the list.
- Keyboard: `e2e` goes through the main scenario with only the Tab, Enter, Space keys.
- Review looks at what axe does not catch: meaningful labels, focus order, states without color.

### If there is no UI (CLI)

- Output for humans and for machines is separated (`--json`), errors go to stderr, the exit code is non-zero on any error.
- Color is not the only carrier of meaning, `NO_COLOR` disables color, non-terminal output has no color and no animation.
- Every command has `--help` with examples.


---

## 20. CI/CD and release

GitHub Actions is the mandatory delivery barrier. Run the required jobs against the final PR head, merge without overrides, and check the merge commit on main. A green build confirms only its configured scope, not the full product plan.

The required gate uses `SERVOX_CI_THROUGH=3` and `make gate-stage THROUGH=3`. It leaves 137 later required IDs outside that check; the scoped `make inventory-check` does not advance this boundary. The separate `Whole-project readiness` workflow runs the strict `make criteria` manually or weekly; the current trace reports 135 missing required IDs. CI-tagged or manual items are not passes merely because the static checker exempts them. The load job remains conditional on its real suite, not a substitute for load acceptance.

CI pipeline: triggers `push` to the main branch, `pull_request`, a schedule once a week. The token has read-only permissions. Obsolete runs are cancelled. The runtime version is taken from the version file, dependencies are installed from the lock file, the cache is on. CI actions are pinned to a full commit SHA with the version in a comment, updates are sent by the dependency update bot.

| job        | what it runs                           | why                                                                               |
| ---------- | -------------------------------------- | --------------------------------------------------------------------------------- |
| `gate`     | commit range, hook checks, `inventory-check` and `gate-stage` | format, lint, types, documents, traceability, tests, coverage                     |
| `e2e`      | `build`, then `e2e`                    | built artifact, headers and accessibility; no CI capture containing credentials        |
| `audit`    | `audit`                                | dependency vulnerabilities, including on a schedule                               |
| `secrets`  | `secrets`                              | secrets in history                                                                |
| `mutation` | `mut` on pull requests                 | weak tests of pure modules                                                        |
| `load`     | the load and resource tests of slice E | the performance budget, concurrency                                               |
| `links`    | a check of links in documents          | broken links                                                                      |
| `testhost` | `integration` on Debian (required); Rocky remains manual | a real sshd, systemd, sudo, `node_exporter`, Ansible (if in the image)      |

At this delivery boundary the eight required CI jobs are `gate`, `e2e`, `audit`, `secrets`, `mutation`, `links`, `load-readiness` and `testhost (debian)`. Only the separate `load` job is conditional. The owner deferred automatic Rocky Linux verification. Its existing fixture remains available on request via `make integration TESTHOST_FLAVOR=rocky`; passing the Debian job is not evidence for Rocky. No automatic release or deploy is enabled by these checks.

Main branch protection (once, by hand): mandatory checks `gate`, `e2e`, `audit`, `secrets`, `mutation`; merging through a pull request even if there is a single developer; force push is forbidden.

A release by the tag `v*.*.*`:

1. `gate` and `e2e`.
2. A check: the version in the manifest, the top CHANGELOG entry and the tag match.
3. `build`, an archive of the artifact and a checksum file.
4. For the container: an image with SBOM and provenance to the registry, version tags and `latest`.
5. Publishing the release with artifacts, sums and the version text from the CHANGELOG.

Only the release job has write permissions (releases, packages).

Container: a multi-stage build, the targets `slim` (a minimal image without Ansible) and `full` (with `ansible-core` and `bubblewrap`), runs as non-root (uid 10001), data in the volume `/data`, a read-only root file system, the readiness check in `HEALTHCHECK` via `servox healthcheck` (there is no `curl` in the image), the port in examples is published to the local address.

Deploy. There is no auto-deploy, the owner installs the release themselves: a Docker image or a binary with a systemd unit, both paths are described in the README. Rules for any variant: configuration through environment variables, secrets through the platform, migrations only forward and with a backup before them, rollback is the previous version plus a copy of the data, the rollout stops on a negative readiness check.

Versioning follows SemVer. A new schema migration goes into the CHANGELOG, and before an update the README advises making a backup.
