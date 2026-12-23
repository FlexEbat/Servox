# Owner-approved project decisions

Confirmed on 2026-12-23. These decisions resolve specific differences from the version 2 specification; the specification text remains unchanged.

- **Source of requirements:** `tech.en.md` is the authoritative document despite the translation label in its historical header.
- **License:** Servox is published under the Apache License 2.0 in the original repository's `LICENSE`. This replaces the GPL-3.0-or-later selection in the specification. It does not change the licenses of third-party packages.
- **Go:** use the exact Go 1.26.12 toolchain pinned in `go.mod` rather than the original 1.25 series.
- **README:** the owner requested removal of the interim top-level README. Write the final English README with the documentation and release work. Its absence is intentional, not completion of those documentation criteria.
- **Design:** [Signal Desk](design-system.md) is the interface contract for the account screens and the shared navigation. See [Audit, API tokens, and single sign-on](security-identity.md) for the corresponding operator controls.
- **Verification:** GitHub Actions runs the complete current-slice pipeline for changes. The main gate checks every required criterion through slice 3; the other 137 required criteria are not marked passed. The separate `Whole-project readiness` workflow runs the strict all-slices trace on request and weekly. It is expected to fail until the remaining criteria have real tests. No release, deploy, or branch-protection change is part of this publication.
- **Server catalog:** [Offline server inventory](server-inventory.md) defines local metadata, maintenance, access and the exact boundary of the partial server work. It does not imply remote access or advance the full-stage gate.
- **Linux fixtures:** Debian is required on every change. The owner has deferred automatic Rocky Linux verification. Its fixture remains available on demand with `make integration TESTHOST_FLAVOR=rocky`; this policy does not certify Rocky Linux.
