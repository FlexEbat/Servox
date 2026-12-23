# Owner-approved project decisions

Confirmed on 2026-12-23. These decisions resolve specific differences from the version 2 specification; the specification text remains unchanged.

- **Source of requirements:** `tech.en.md` is the authoritative document despite the translation label in its historical header.
- **License:** Servox is published under the Apache License 2.0 in the original repository's `LICENSE`. This replaces the GPL-3.0-or-later selection in the specification. It does not change the licenses of third-party packages.
- **Go:** use the exact Go 1.26.12 toolchain pinned in `go.mod` rather than the original 1.25 series.
- **README:** the owner requested removal of the interim top-level README. Write the final English README with the documentation and release work. Its absence is intentional, not completion of those documentation criteria.
- **Design:** [Signal Desk](design-system.md) is the accepted interface contract for subsequent implementation. This publication does not claim that existing screens have been restyled.
- **Verification:** GitHub Actions runs the complete current-slice pipeline for changes. The main gate checks every required criterion through slice 2; the other 148 required criteria are not marked passed. The separate `Whole-project readiness` workflow runs the strict all-slices trace on request and weekly. It is expected to fail until the remaining criteria have real tests. No release, deploy, or branch-protection change is part of this publication.
