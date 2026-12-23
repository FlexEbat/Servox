# Offline server inventory

The **Servers** catalog stores operator-entered metadata in Servox. Creating a card does not contact the address, verify a host, import credentials, start a terminal, or enqueue any remote work. A stored host is text, never an outbound link. This release intentionally does not implement remote enrollment or monitoring.

## Working with cards

Open **Каталог серверов**. An administrator can create a card with a name, an address without a scheme or port, and a separate port (1–65535). The optional country is an assigned uppercase ISO 3166-1 alpha-2 code. Tags are lowercase, start with a letter or digit, and may also contain underscores and hyphens; a card accepts up to 20 tags of at most 32 characters. Assign a section when departments or sites need their own view. Renaming or deleting a section does not delete its cards.

Search matches literal text in names and addresses, including `%` and `_`; case and canonically equivalent Unicode spellings compare alike. Filters for section, country, tag, and recorded status may be combined. Newly created cards show **Доступность не проверялась**. An existing offline marker is historical, not a live check. Other operational states are not presented as current availability.

| Operation | Minimum access |
| --- | --- |
| List/read sections, tags, and cards | Viewer |
| Set/clear a local card's maintenance deadline | Operator |
| Create/edit card metadata and sections | Administrator |
| Forget a local card | Administrator, fresh step-up, exact current name |

Access requires an authenticated, unrestricted browser session; the catalog does not expand the rights of previously issued API tokens. Existing origin and CSRF checks apply. The UI offers only permitted actions; the server always rechecks permissions.

A maintenance deadline must be later than the server's current time and no more than 30 days ahead. `null` clears it. This is a stored window, not a remote action. Forget removes only a locally owned card, without contacting the recorded machine. Active or indeterminate runs, unresolved alerts, or an active terminal prevent removal; completed job and terminal history retains its server name, and audit records retain their numeric target. Managed/imported records and records with operational dependencies are read-only here: absence of credentials is not proof of local ownership.

## API

All paths below are under `/api/v1`. IDs are canonical positive decimal **strings**. List responses have `items` and `total`; empty collections are arrays.

- `GET /groups`; `POST /groups` or `PATCH /groups/{id}` with `name` and optional integer `position` (0–1,000,000); `DELETE /groups/{id}` detaches local cards and refuses if it would disturb managed data.
- `GET /tags` lists assigned tags. Create, replace, or remove assignments using the card's `tags` array; unassigned tags are not independent records.
- `GET /servers` accepts `group_id`, `country`, `tag`, `status` (recorded `offline` or `unknown`), `q`, `page` (one-based), and `limit` (default 20, maximum 200). `GET /servers/{id}` returns one card.
- `POST /servers` requires `name`, `host`, `port`; optional fields are `group_id` (nullable), `country`, `description`, `tags`. A nonempty `PATCH /servers/{id}` changes only supplied fields. Credential, bastion, provisioning and computed-status fields are not accepted.
- `PUT /servers/{id}/maintenance` requires `until` (RFC 3339 instant or `null`). `DELETE /servers/{id}` requires exactly the supported mode `forget` and `confirm_name`. Neither operation connects to a machine.

Successful mutations and rejected requests enter the existing audit trail. Audit records contain the actor, action, stable numeric target where known and outcome, not the host, description, tags, request body or credentials.

## Verification boundary

`make inventory-check` exercises the offline metadata, filtering and maintenance contracts, the permission and audit paths, and rollback on storage errors. The GitHub browser job also opens the actual application on loopback with ephemeral test data. These checks cover S4.1 and S4.11. Only the local metadata aspects of S4.9 (forget), S4.10 (stored status), S4.13 (display) and S4.15 (catalog screens) are available, not those criteria in full.

S4.2–8, S4.12, S4.14 and S4.16–18 are not implemented. There is no fingerprint scan, remote provisioning/key management, connection pool, polling or bastion support. The required complete-stage CI boundary remains **3**. The separate whole-project trace intentionally reports missing future work instead of treating this scoped inventory as a complete server-management stage.
