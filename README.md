<p align="center">
  <img src="docs/assets/banner.svg" alt="okt — Read-only Okta diagnostics" width="760">
</p>

<p align="center">
  <a href="https://github.com/yuandrk/okt/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/yuandrk/okt/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="LICENSE"><img alt="Apache License 2.0" src="https://img.shields.io/badge/license-Apache_2.0-blue"></a>
  <a href="https://github.com/yuandrk/okt/releases"><img alt="Releases for macOS and Linux" src="https://img.shields.io/badge/releases-macOS%20%7C%20Linux-57606a"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#common-workflows">Workflows</a> ·
  <a href="#automation">Automation</a> ·
  <a href="#security">Security</a> ·
  <a href="#documentation">Docs</a>
</p>

**`okt` is a read-only Okta CLI for service desks and IAM teams.** Investigate
sign-in failures, trace application assignments and audit accounts from the
terminal or a CI job.

## Access check

```sh
okt access check alice@example.com Slack
```

<p align="center">
  <img src="docs/assets/access-check.svg" alt="BLOCKED: Alice is locked out. Slack is active and assigned through Engineering. Okta returned no active MFA factor." width="760">
</p>

Alice has a Slack assignment through Engineering, but her account is locked.
The lockout is a confirmed blocker. The absence of a reported active MFA
factor is a warning, not proof that MFA prevents sign-in.

[`access check`](docs/why.md) does not attempt a sign-in. `INCONCLUSIVE` means
the evidence is insufficient. `NO_BLOCKERS_FOUND` does not guarantee access.
Optional `--policies` simulation adds evidence without changing the verdict.

## Features

- **Sign-in diagnostics** — review account status, reported factors and recent System Log events.
- **Assignment analysis** — distinguish direct and group assignments, compare memberships and trace group changes.
- **Access reviews** — find stale accounts, inspect admin roles and review apps with no visible assignments.
- **Multiple orgs** — switch between named profiles with `--profile` and verify the active identity with `okt whoami`.

## Install

### Build from source

Requires [Go 1.26](go.mod) or later, Git and Make. This works before the first release.

```sh
git clone https://github.com/yuandrk/okt.git
cd okt
make build
./okt --help
```

Run `./okt` from the checkout or put the binary on your `PATH` to use `okt` below.

### Release binaries

After the first public [release](https://github.com/yuandrk/okt/releases),
install on macOS or Linux (amd64 or arm64):

```sh
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/yuandrk/okt/main/install.sh | sh
```

The installer checks the binary against `SHA256SUMS` and writes to `~/.local/bin`
by default. It does not use `sudo` or edit shell startup files.

<details>
<summary>Pinned and offline installs</summary>

For a pinned install, review a local copy of `install.sh`. Obtain the tag and
the SHA-256 of **the manifest** from a trusted source independent of the
downloaded assets. Replace both placeholders:

```sh
OKT_VERSION=vX.Y.Z OKT_MANIFEST_SHA256='<64 lowercase hex characters>' sh install.sh
```

For offline installation, set `OKT_VERSION` and point `OKT_INSTALL_FROM` at
the directory containing the binary and `SHA256SUMS`. Use `OKT_INSTALL_DIR`
to change the destination. See [release verification](docs/releases.md#release-authenticity-and-trust-model).

</details>

## Quick start

An Okta administrator must first [configure the OAuth app](docs/browser-login.md).
Then sign in through your browser and check API access:

```sh
okt init
okt doctor
okt user search 'ali'
okt user troubleshoot alice@example.com
okt access check alice@example.com Slack
```

Use `okt login` to renew a session. For a second org, run `okt init --profile prod`,
then verify the identity with `okt whoami --profile prod`. Pass `--profile prod`
on each command or set `OKTOOL_PROFILE=prod` for the shell session.

## Common workflows

| Task | Example |
| --- | --- |
| [List assigned applications](docs/user-access.md) | `okt user access alice@example.com` |
| [Review recent account changes and sign-in failures](docs/user-timeline.md) | `okt user timeline alice@example.com` |
| [Follow failed sign-ins](docs/logs.md#follow) | `okt logs failures --user alice@example.com --follow` |
| [Trace FastPass, Platform SSO and Desktop MFA problems](docs/logs-device-access.md) (experimental) | `okt logs device-access --user alice@example.com` |
| [Check whether FastPass works for a user](docs/user-fastpass.md) (experimental) | `okt user fastpass alice@example.com` |
| [Show Platform SSO and Desktop MFA enrollments](docs/user-psso.md) (experimental) | `okt user psso alice@example.com` |
| [Check Platform SSO and Okta Verify on this Mac](docs/mac-status.md) (experimental) | `okt mac status` |
| [Compare group memberships](docs/user-diff.md) | `okt user diff alice@example.com bob@example.com` |
| [Inspect application assignments](docs/app-members.md) | `okt app members Slack` |
| [Review one page of active users for stale logins and missing active factors](docs/audit.md) | `okt audit --days 90` |
| [List admin role assignments](docs/admins.md) | `okt admins` |

**Experimental** commands have not been verified against a live Okta org with
FastPass, Platform SSO or Desktop MFA. Confirm their findings in the Okta Admin
Console before acting on them. Their output may change in a minor release.

Check the time window and truncation indicators before interpreting a report.
Use `--after` to continue paginated listings. Run `okt <command> --help` for
the flags supported by each command.

## Automation

Use JSON for decisions and CSV for tabular exports on supported commands.

```sh
okt access check alice@example.com Slack -o json
okt users --status LOCKED_OUT -o csv > locked-out.csv
okt describe access check -o json
```

`-o json` writes one document to stdout. Branch on `result.verdict`,
`result.assessment.reasons[].code` or `error.code`, not the display text.
A finding can have `ok: true` and exit code `1`.

| Exit | Meaning |
| --- | --- |
| `0` | Command succeeded. Reports such as `audit` can still contain findings. |
| `1` | `access check` returned `BLOCKED` or `INCONCLUSIVE`, or a `doctor` check failed. |
| `2` | Tool error, such as invalid configuration, invalid flags or an API failure. |

Use `--api-stats` for request counts, `--max-requests` to cap attempts including
retries, and `--max-wait` to cap cumulative scheduled retry delays, not runtime.
See the [automation guide](docs/automation.md) for the JSON contract and examples.

## Security

`okt` does not modify Okta resources or send usage telemetry. Browser sign-in
stores credentials in the OS secure store and writes a local profile.

For CI, supply `OKTA_ORG_URL` and `OKTA_API_TOKEN` through a secret manager.
Use least privilege. Setting either variable overrides browser authentication;
do not combine token credentials with an explicit profile.

Review stderr before sharing diagnostics: `--debug` output can include IDs
and cursors. [Report vulnerabilities privately](SECURITY.md).

## Documentation

[Command guides](docs/) · [Browser sign-in](docs/browser-login.md) ·
[Configuration](docs/configuration.md) · [Development](docs/development.md) ·
[Releases](docs/releases.md)

## License

[Apache License 2.0](LICENSE)
