SHELL := /bin/sh
.DEFAULT_GOAL := gate
GO ?= go
NPM ?= npm
BUILD_OUTPUT ?= bin/servox
GO_TOOLCHAIN := $(shell awk '$$1=="toolchain" {print $$2}' go.mod)
GOLANGCI_LINT ?= $(CURDIR)/bin/tools/golangci-lint
ifeq ($(GOLANGCI_LINT),$(CURDIR)/bin/tools/golangci-lint)
lint test: $(GOLANGCI_LINT)
$(GOLANGCI_LINT): go.mod
	mkdir -p bin/tools
	GOTOOLCHAIN=$(GO_TOOLCHAIN) GOBIN=$(CURDIR)/bin/tools $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0
endif
.PHONY: fmt fmt-write lint types test build gate web-build

web/node_modules/.package-lock.json: web/package.json web/package-lock.json
	$(NPM) --prefix web ci --ignore-scripts --no-audit --no-fund

web-build: web/node_modules/.package-lock.json
	$(NPM) --prefix web run build

fmt: web/node_modules/.package-lock.json
	@test -z "$$(gofmt -l cmd internal scripts web/embed.go)" || (gofmt -l cmd internal scripts web/embed.go; exit 1)
	$(NPM) --prefix web run fmt
	web/node_modules/.bin/prettier --check "e2e/*.{ts,json}" $(wildcard README.md) scripts/quality/README.md

fmt-write: web/node_modules/.package-lock.json
	gofmt -w cmd internal scripts web/embed.go
	$(NPM) --prefix web run fmt-write
	web/node_modules/.bin/prettier --write "e2e/*.{ts,json}" $(wildcard README.md) scripts/quality/README.md

lint: web-build
	$(GOLANGCI_LINT) run --allow-serial-runners
	$(GO) run ./scripts/lint-rules
	$(NPM) --prefix web run lint

types: web-build
	$(GO) vet ./...
	$(GO) vet -tags=integration ./internal/sshx
	$(GO) build ./...
	$(NPM) --prefix web run types

test: web-build
	GOLANGCI_LINT="$(GOLANGCI_LINT)" $(GO) test -race ./...
	$(NPM) --prefix web run test

build: web-build
	CGO_ENABLED=0 $(GO) build -trimpath -o "$(BUILD_OUTPUT)" ./cmd/servox

# The canonical English project requirements are kept at the repository root.
SPEC ?= tech.md
THROUGH ?=
MSG_FILE ?=
TESTHOST_FLAVOR ?= debian
LEFTHOOK := $(CURDIR)/bin/tools/lefthook
GITLEAKS := $(CURDIR)/bin/tools/gitleaks
GOVULNCHECK := $(CURDIR)/bin/tools/govulncheck
.PHONY: docs criteria criteria-stage gate-stage commit integration gate-full audit secrets hooks e2e hook-smoke

include scripts/quality/tasks.mk

docs:
	$(GO) run ./scripts/check-docs

criteria:
	$(GO) run ./scripts/check-criteria -spec "$(SPEC)"

criteria-stage:
	@test -n "$(THROUGH)" || { echo 'Specify the inclusive slice, e.g. THROUGH=0B.' >&2; exit 1; }
	$(GO) run ./scripts/check-criteria -spec "$(SPEC)" -through "$(THROUGH)"

# Catalog verification does not advance the complete-stage boundary.
.PHONY: inventory-check
inventory-check: web-build
	@set -eu; tests=$$($(GO) test -list '^(TestS4_(1|11)[A-Z]|TestHostKey|TestVerifiedAccess|TestInventoryServiceKey|TestInventoryBulkMaintenance|TestRecordedFacts|TestServiceProof|TestServiceCandidate)' ./internal/httpapi); \
	for test in TestS4_1CatalogHTTPRolesAuditAndLiteralSearch TestS4_11MaintenanceHTTPRoleAndWindow TestHostKeyHTTPDefaultDenyAndRoleChecks TestHostKeyHTTPAllowedFixtureDoesNotExposePeerOrChangeCard TestHostKeyTrustAndVerifyHTTPDefaultDeny TestVerifiedAccessRequiresActualTLSAndBoundedBody TestInventoryServiceKeyHTTPRoleTLSAndProjection TestInventoryBulkMaintenanceHTTPAtomicRolesAndRevision TestInventoryBulkMaintenanceBodyBound TestRecordedFactsHTTPDefaultDenyAndIngress TestServiceProofHTTPDefaultDenyExactFields TestServiceProofPhysicalIngressBound TestServiceCandidateHTTPDefaultDenyLifecycle TestServiceCandidatePhysicalIngressBound; do \
	  printf '%s\n' "$$tests" | grep -Fxq "$$test" || { echo "Missing inventory check: $$test" >&2; exit 1; }; \
	done
	@set -eu; tests=$$($(GO) test -list '^(TestS4_2SignedHostKeyList|TestHostKeyInspectionStopsBeforeAuthentication|TestVerifiedAccessActualPanelHandler|TestVerifiedAccessNeverAuthenticatesOnPinMismatch|TestS4_12ServiceProofTwoCardsActualPanelHandler|TestServiceProofOnePinnedAuthenticationOnly|TestServiceProofSignerOneSignatureAndShortSeedRefusal|TestServiceCandidateActualPanelHandler)$$' ./internal/sshx); \
	  for test in TestS4_2SignedHostKeyList TestHostKeyInspectionStopsBeforeAuthentication TestVerifiedAccessActualPanelHandler TestVerifiedAccessNeverAuthenticatesOnPinMismatch TestS4_12ServiceProofTwoCardsActualPanelHandler TestServiceProofOnePinnedAuthenticationOnly TestServiceProofSignerOneSignatureAndShortSeedRefusal TestServiceCandidateActualPanelHandler; do \
	  printf '%s\n' "$$tests" | grep -Fxq "$$test" || { echo "Missing SSH boundary check: $$test" >&2; exit 1; }; \
	done
	$(GO) test -race -count=1 -run '^(TestS4_(1|2|11|12)[A-Z]|TestLocalInventory|TestInventory|TestUnknownCatalog|TestHostKey|TestMembershipAndCIDR|TestRecordedFacts|TestEndpointRevision|TestVerifiedAccess|TestServiceProof|TestServiceCandidate)' ./internal/validate ./internal/config ./internal/sshx ./internal/store ./internal/auth ./internal/httpapi

gate-stage: fmt lint types docs criteria-stage cov

commit:
	@if test -n "$(MSG_FILE)"; then $(GO) run ./scripts/check-commit-msg "$(MSG_FILE)"; else $(GO) run ./scripts/check-commit-msg; fi

$(LEFTHOOK): go.mod
	mkdir -p bin/tools
	GOTOOLCHAIN=$(GO_TOOLCHAIN) GOBIN="$(CURDIR)/bin/tools" $(GO) install github.com/evilmartians/lefthook@v1.13.6

$(GITLEAKS): go.mod
	mkdir -p bin/tools
	GOTOOLCHAIN=$(GO_TOOLCHAIN) GOBIN="$(CURDIR)/bin/tools" $(GO) install github.com/zricethezav/gitleaks/v8@v8.30.1

$(GOVULNCHECK): go.mod
	mkdir -p bin/tools
	GOTOOLCHAIN=$(GO_TOOLCHAIN) GOBIN="$(CURDIR)/bin/tools" $(GO) install golang.org/x/vuln/cmd/govulncheck@v1.11.0

audit: web-build $(GOVULNCHECK)
	@rc=0; "$(GOVULNCHECK)" ./... || rc=1; $(NPM) --prefix web audit --omit=dev --audit-level=high || rc=1; exit $$rc

.PHONY: require-worktree require-history
require-worktree:
	@test "$$(git rev-parse --is-inside-work-tree 2>/dev/null)" = true || { echo "A Git worktree is required." >&2; exit 1; }

require-history: require-worktree
	@git rev-parse --verify HEAD >/dev/null || { echo "A Git checkout with history is required." >&2; exit 1; }

secrets: require-history $(GITLEAKS)
	"$(GITLEAKS)" detect --source . --log-opts=--all --redact --no-banner

hooks: require-worktree $(LEFTHOOK)
	"$(LEFTHOOK)" install

hook-smoke: $(LEFTHOOK)
	sh scripts/hook-smoke.sh

integration: web-build $(GOLANGCI_LINT)
	sh scripts/testhost-BUG-7-cleanup-test.sh
	python3 scripts/testhost-BUG-11-suite-test.py
	GOLANGCI_LINT="$(GOLANGCI_LINT)" sh scripts/testhost.sh "$(TESTHOST_FLAVOR)"

gate: fmt lint types docs criteria cov

gate-full: gate build integration e2e

e2e/node_modules/.package-lock.json: e2e/package.json e2e/package-lock.json
	$(NPM) --prefix e2e ci --ignore-scripts --no-audit --no-fund

# Compile the production UI first. The test-only component bundle is external
# and must never be embedded in the binary or written to the LAN preview.
e2e: web-build e2e/node_modules/.package-lock.json
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/servox-e2e ./cmd/servox
	$(NPM) --prefix web run build -- --mode component-test
	PLAYWRIGHT_BROWSERS_PATH=$${PLAYWRIGHT_BROWSERS_PATH:-$(CURDIR)/bin/tools/browsers} e2e/node_modules/.bin/playwright install chromium --only-shell
	PLAYWRIGHT_BROWSERS_PATH=$${PLAYWRIGHT_BROWSERS_PATH:-$(CURDIR)/bin/tools/browsers} $(NPM) --prefix e2e run test
