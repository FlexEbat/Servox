# Project-local check tools; never install into the user's PATH.
QUALITY_COVER := $(CURDIR)/bin/tools/go-test-coverage
QUALITY_MUT := $(CURDIR)/bin/tools/gremlins

$(QUALITY_COVER): go.mod scripts/quality/tasks.mk
	mkdir -p bin/tools
	GOTOOLCHAIN=$(GO_TOOLCHAIN) GOBIN="$(CURDIR)/bin/tools" $(GO) install github.com/vladopajic/go-test-coverage/v2@v2.19.0

$(QUALITY_MUT): go.mod
	mkdir -p bin/tools
	GOTOOLCHAIN=$(GO_TOOLCHAIN) GOBIN="$(CURDIR)/bin/tools" $(GO) install github.com/go-gremlins/gremlins/cmd/gremlins@v0.6.0

.PHONY: cov cov-go cov-web mut
cov: cov-go cov-web
ifeq ($(GOLANGCI_LINT),$(CURDIR)/bin/tools/golangci-lint)
cov-go: $(GOLANGCI_LINT)
endif
cov-go: web-build $(QUALITY_COVER)
	GOLANGCI_LINT="$(GOLANGCI_LINT)" $(GO) test -race -coverpkg=./... -coverprofile=coverage.out ./...
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/entrypoints.py
	$(QUALITY_COVER) --config scripts/quality/coverage.yml
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/quality -p 'test_*.py'
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/exceptions.py go coverage.out
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/pure.py coverage
	GOLANGCI_LINT="$(GOLANGCI_LINT)" PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/rest.py

cov-web: web/node_modules/.package-lock.json
	$(NPM) --prefix web run cov
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/exceptions.py ts bin/coverage-web/coverage-final.json

mut: $(QUALITY_MUT)
	GOTOOLCHAIN=$(GO_TOOLCHAIN) $(GO) mod download
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/pure.py mutation
