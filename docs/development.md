# Development

Prerequisites: Go (version from `go.mod`), `gofmt`, `git`, `bash` and GNU make 3.81+.
No Okta credentials or network access to a tenant are needed; tests use
synthetic fixtures, and CI runs the same `make ci`.

```sh
make fmt        # rewrite tracked Go files with gofmt (writes files)
make fmt-check  # fail if tracked Go files need formatting (read-only)
make vet        # go vet ./...
make lint       # staticcheck (pinned in tools/go.mod, checksummed in tools/go.sum)
make test       # go test -race -count=1 ./...
make build      # go build -o okt ./cmd/oktool (binary at ./okt, git-ignored)
make ci         # fmt-check, vet, lint, test, build (default)
make verify     # go mod verify + go mod tidy -diff for the main and tools modules
make vuln       # govulncheck ./... (reachable vulnerabilities; needs network; run in CI)
make dist       # release binaries + SHA256SUMS in dist/ (VERSION=dev by default)
```

## Tooling pins and update policy

- Dev tools live in the isolated `tools/` module (`tools/go.mod`, `tools/go.sum`), run with
  `go tool -modfile=tools/go.mod` against the main module. They add nothing to the app's
  dependencies. `make lint` (also run by the release job) uses only this tracked, checksummed pin.
- CI (`.github/workflows/ci.yml`) runs `make verify`, `make ci` and `make vuln`. `make vuln`
  fails on vulnerabilities reachable from the code; there is no suppression list. It downloads
  from the Go vulnerability database, so it is not part of `make ci`. CI uses the latest 1.26.x
  Go patch (`go-version: '1.26'`, `check-latest`).
- Updating a tool: `cd tools && go get -tool <pkg>@<version> && go mod tidy`, then review the
  `tools/go.mod` and `tools/go.sum` diff (new modules, versions, hashes) before merging.
  Re-run `make verify lint vuln`.
- Updating GitHub Actions: pin by full commit SHA with the version in a comment. Verify the SHA
  belongs to the release tag in the upstream repository, review the upstream changelog, and keep
  `ci.yml` and `release.yml` on the same SHAs. Do not widen `permissions`.
- Dependabot (`.github/dependabot.yml`) opens weekly PRs for Actions and both Go modules;
  review them like any other change, including checksum changes.

## Running against a Preview org

```sh
cp .env.example .env        # fill in a Preview org URL and API token
set -a; source .env; set +a
go run ./cmd/oktool config  # validates env; never prints the token
```

Releases are described in [releases.md](releases.md).
See [SECURITY.md](../SECURITY.md) for private vulnerability reporting.
