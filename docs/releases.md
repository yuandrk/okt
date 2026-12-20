# Releases

Releases are raw binaries built with cgo disabled (`CGO_ENABLED=0`, `-trimpath`; macOS binaries
still use system libraries) for linux/darwin x amd64/arm64, named `okt_<tag>_<os>_<arch>`, plus
`SHA256SUMS`.

## Check for a newer release

```sh
okt --version        # installed version, offline
okt update           # compare against GitHub's latest release
okt update -o json   # same check for scripts
```

`okt update` uses the GitHub CLI (`gh`) to query the latest release of
`yuandrk/okt` on `github.com`. For the private repository, sign in to
`gh` with an account that can read it. No Okta session or API token is
needed. The check runs only when requested. It does not download release
assets, run the installer or replace the binary.

In JSON, read `result.current_version`, `result.latest_version` and
`result.update_available`. The comparison uses numeric `vMAJOR.MINOR.PATCH`
components. For example, `v0.10.0` is newer than `v0.9.0`.

| `update_available` | Meaning |
| --- | --- |
| `true` | GitHub's latest release is newer. |
| `false` | The installed release is the same version or newer. |
| `null` | The local build (for example `dev`) has no comparable stable version. |

Exit 0 means the check completed, not that an update is needed. A failed
lookup exits 2. If `UPDATE_CHECK_FAILED` appears, check that `gh` is on
`PATH`, your GitHub account can read the repository and a stable release
is available. A failed check does not mean the binary is up to date.

The check compares versions only. It does not verify that a compatible
asset exists or authenticate the binary. See [Download and verify a binary](#download-and-verify-a-binary)
before installing a release.

## Publishing

The owner publishes by pushing a **new** stable tag `vMAJOR.MINOR.PATCH` (lightweight or annotated)
that points at a commit on `main`. Which version to release is the owner's decision. The `release`
workflow checks the tag format and that the commit is on `main`, runs `make ci`, builds with
`make dist VERSION=<tag>`, checks the native `--version` and the checksums, and creates the GitHub
release. It fails instead of modifying an existing release. If it fails, fix forward under a new
version or re-run the workflow.

Trust boundary: a tag push runs the workflow file from the tagged commit, and the workflow has
`contents: write`. Anyone able to push a `v*` tag can therefore run (and alter) it; the workflow does
not check who pushed. Keep tag creation limited to trusted releasers: restrict `v*` with a tag
ruleset where the plan supports it, otherwise restrict write access to the repository (including
collaborators, GitHub Apps, deploy keys and tokens). Nothing here configures either setting.

### Repository protection checklist

- [ ] Set the default Actions `GITHUB_TOKEN` permission to read-only. Explicit workflow
  `permissions:` blocks, such as `contents: write` in `release`, still apply.
- [ ] Disable approval of pull requests by Actions.
- [ ] Protect `main` under **Settings → Rules** or **Branches** where supported.
- [ ] Require the `test` check from `ci` on `main`. Verify the check name and Actions source.
- [ ] Restrict creation, updates and deletion of `v*` tags to trusted releasers. Until a tag
  ruleset is available, restrict repository write access instead.
- [ ] Review collaborators, deploy keys, installed GitHub Apps and external tokens.

### Local build

Local build (writes only to git-ignored `dist/`, replacing it):

```sh
make dist VERSION=v0.0.0-local
```

## Download and verify a binary

`install.sh` (see the README) performs the same check automatically: the manifest must name the
binary exactly once with a 64-hex hash that matches, otherwise nothing is installed. The manual
steps below do the same by hand.

Download one binary from the private repo (needs an authenticated `gh`) and verify its SHA-256
**before** it is made executable or run. Edit `V`, `OS` (`linux`/`darwin`) and `ARCH`
(`amd64`/`arm64`). The subshell stops at the first failure (the manifest must name the file exactly once, and a hash mismatch fails before `chmod` or execution), even in an interactive shell, and
works in a fresh temporary directory:

```sh
(
set -eu
V=vX.Y.Z; OS=linux; ARCH=amd64
A=okt_${V}_${OS}_${ARCH}
d=$(mktemp -d); cd "$d"
gh release download "$V" -R yuandrk/okt -p "$A" -p SHA256SUMS
n=$(awk -v f="$A" 'NF==2 && $2==f {c++} END {print c+0}' SHA256SUMS)
[ "$n" = 1 ]
want=$(awk -v f="$A" 'NF==2 && $2==f {print $1}' SHA256SUMS)
case $want in *[!0-9a-f]*) echo "bad hash" >&2; exit 1;; esac
[ "${#want}" = 64 ]
if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$A")
else got=$(shasum -a 256 "$A"); fi
got=${got%% *}
[ "$got" = "$want" ]
chmod +x "$A"
out=$("./$A" --version)
[ "$out" = "okt version $V" ]
echo "verified: $d/$A"
)
```

## Release authenticity and trust model

**Default (today, private repository).** `SHA256SUMS` is published next to the binaries by the same
workflow, so it detects corruption, not substitution: anyone who can replace the binary can replace
the manifest. Only GitHub access control and the release workflow protect a private release.

**Optional manifest pin (all releases).** Every release run writes the tag, the actual source commit
and the SHA-256 of `SHA256SUMS` to the GitHub Actions job summary, a channel separate from the
release assets. Read the digest from that run (or from a trusted record of it) and pass it to the
installer. A digest taken from the same release assets is not independent and must not be used.

```sh
OKT_VERSION=vX.Y.Z OKT_MANIFEST_SHA256='paste the 64 lowercase hex characters here' sh install.sh
```

With `OKT_MANIFEST_SHA256` set, `install.sh` requires `OKT_VERSION`, accepts only exactly 64
lowercase hex characters (empty, multiline, uppercase or prefixed values are rejected before any
download), and checks the downloaded `SHA256SUMS` bytes against the pin **before parsing them**. The
usual mandatory binary checksum against that manifest still runs before anything is installed or
executed (gh, curl, wget and `OKT_INSTALL_FROM` alike). Any failure aborts: no downgrade to
unpinned mode, no change to an existing install, nothing is executed. Without the variable the
behavior is unchanged. The pin is only as trustworthy as the channel it came from, and it does not
protect against a compromised release workflow, which would publish a matching digest too.

**Public releases: build provenance.** When the repository is public (checked at release time; an
unknown visibility fails the release), the workflow attests `dist/SHA256SUMS` with
`actions/attest` (pinned by SHA, `create-storage-record: false`, no registry) and publishes the
bundle as `SHA256SUMS.sigstore.json`. Attestation failure fails the release; there is no unattested
public fallback. Private repositories get no attestation: private attestations need GitHub
Enterprise Cloud and nothing from a private repository is sent to the public Sigstore log. Because
the manifest lists every binary hash, attesting it covers all binaries once the binary is checked
against the verified manifest (the installer does this).

Permissions added to the release job: `id-token: write` (OIDC token for the signing certificate) and
`attestations: write`, on top of `contents: write`. They are used only by the attest step; GitHub
sets permissions per job, so private releases carry them unused and run no OIDC-using action.

Verify online (needs `gh`, network, trusted `gh`):

```sh
gh release download vX.Y.Z -R yuandrk/okt -p SHA256SUMS -p SHA256SUMS.sigstore.json
gh attestation verify SHA256SUMS -R yuandrk/okt --bundle SHA256SUMS.sigstore.json \
  --signer-workflow yuandrk/okt/.github/workflows/release.yml --source-ref refs/tags/vX.Y.Z
```

Verify offline, against a trusted root you fetched earlier on a trusted machine:

```sh
gh attestation trusted-root > trusted_root.jsonl   # once, online; keep it safe
gh attestation verify SHA256SUMS -R yuandrk/okt --bundle SHA256SUMS.sigstore.json \
  --custom-trusted-root trusted_root.jsonl \
  --signer-workflow yuandrk/okt/.github/workflows/release.yml --source-ref refs/tags/vX.Y.Z
```

Only after verification succeeds, bind the verified manifest to the installer by digest.
Use a trusted directory where other users cannot replace the verified file:

```sh
d=$(shasum -a 256 SHA256SUMS | cut -d' ' -f1)   # or sha256sum
OKT_VERSION=vX.Y.Z OKT_MANIFEST_SHA256=$d OKT_INSTALL_FROM=. sh install.sh
```

(`OKT_INSTALL_FROM` also needs the binary `okt_vX.Y.Z_<os>_<arch>` in that directory.)

Limitations: you must already trust the installer script you run, `gh`, and the trusted root. The
attestation proves the manifest was produced by that workflow at that tag in this repository; it
does not protect against a compromised workflow, a malicious commit on `main`, or anyone able to
push release tags (see Trust boundary). The pin does not prove who built the binaries.
