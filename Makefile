GO ?= go
# Dev tools (staticcheck, govulncheck) are pinned in the isolated tools/go.mod
# with checksums in tools/go.sum. -modfile keeps them out of the main module
# while the tools still analyze the main module in the current directory.
TOOLS_MOD := tools/go.mod
TOOL := $(GO) tool -modfile=$(TOOLS_MOD)

# git ls-files keeps untracked directories such as .worktrees/ out of gofmt.
GO_FILES := $(shell git ls-files '*.go')

.DEFAULT_GOAL := ci
.PHONY: fmt fmt-check vet lint test build ci dist verify vuln

fmt:
	gofmt -w $(GO_FILES)

fmt-check:
	@files=$$(gofmt -l $(GO_FILES)); \
	if [ -n "$$files" ]; then echo "Files need formatting (run 'make fmt'):" >&2; echo "$$files" >&2; exit 1; fi

vet:
	$(GO) vet ./...

lint:
	$(TOOL) staticcheck ./...

test:
	$(GO) test -race -count=1 ./...

build:
	$(GO) build -o okt ./cmd/oktool

ci: fmt-check vet lint test build

# Module integrity: go mod verify for both modules, and fail if go.mod/go.sum
# are incomplete or drifted from what `go mod tidy` would write.
verify:
	$(GO) mod verify
	$(GO) mod tidy -diff
	cd tools && $(GO) mod verify && $(GO) mod tidy -diff

# Reachable-vulnerability check (needs the Go vulnerability database; not part
# of `make ci`, which stays offline-friendly). Findings are never suppressed.
vuln:
	$(TOOL) govulncheck ./...

# Release binaries and SHA256SUMS in dist/ (git-ignored). The release workflow
# runs `make dist VERSION=vX.Y.Z`; locally VERSION defaults to dev.
VERSION ?= dev
TARGETS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64

dist:
	rm -rf dist && mkdir dist
	@for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; \
		echo "build dist/okt_$(VERSION)_$${os}_$${arch}"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -buildvcs=false \
			-ldflags "-X main.version=$(VERSION)" -o dist/okt_$(VERSION)_$${os}_$${arch} ./cmd/oktool || exit 1; \
	done
	cd dist && shasum -a 256 okt_* > SHA256SUMS
