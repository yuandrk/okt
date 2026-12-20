<p align="center">
  <img src="docs/assets/banner.svg" alt="okt: explain and audit Okta access from your terminal" width="760">
</p>

<p align="center">
  <b>Read-only Okta diagnostics for service desks and IAM teams.</b><br>
  Check access, investigate sign-in failures and audit assignments.
</p>

<p align="center">
  <a href="https://github.com/yuandrk/okt/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/yuandrk/okt/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Okta: read-only" src="https://img.shields.io/badge/Okta-read--only-3fb950">
  <img alt="Go 1.26" src="https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&amp;logoColor=white">
  <img alt="macOS and Linux, amd64 and arm64" src="https://img.shields.io/badge/macOS%20%7C%20Linux-amd64%20%7C%20arm64-6e7681">
  <img alt="Stable JSON contract" src="https://img.shields.io/badge/JSON-stable%20contract-8957e5">
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#commands">Commands</a> ·
  <a href="#for-scripts-and-ai-agents">Scripts and agents</a> ·
  <a href="#documentation">Docs</a>
</p>

---

`okt access check` compares account status, app status, assignments and MFA
factors reported by Okta. In this example the locked account blocks access.
The missing active factor is a warning, not a second blocker.

<p align="center">
  <img src="docs/assets/access-check.svg" alt="okt access check: Alice is locked out. Slack is active and assigned via Engineering. No active MFA factor was reported." width="760">
</p>

## Highlights

- **Access checks.** [`okt access check`](docs/why.md) returns `BLOCKED`, `INCONCLUSIVE`
  or `NO_BLOCKERS_FOUND` with reason codes. Use `-o json` for remediation guidance.
  No blockers found does not guarantee sign-in.
- **Read-only.** Commands use the Okta Management API through the official Go SDK.
  The optional `--policies` simulation adds evidence without changing Okta or the verdict.
- **Browser sign-in.** No API token on your laptop: one `okt init` serves every read command. API
  tokens remain available for CI.
- **Several orgs.** Named profiles, and every text answer starts with `Org:` so you always see which
  org answered.
- **Built for scripts and agents.** `-o json` prints exactly one JSON document with stable codes;
  `okt describe -o json` is the full contract, and an agent skill ships in
  [`skills/oktool`](skills/oktool/SKILL.md).
- **Looks good in a terminal, stays plain in a pipe.** Colors only on a TTY; `--plain` and
  `NO_COLOR` turn them off.
- **No telemetry.** okt never sends usage data anywhere.

## Install

One-line installer for macOS and Linux (amd64/arm64). It installs `okt` to `~/.local/bin`, verifies
the binary against the release `SHA256SUMS` before installing, never uses sudo and does not edit your
shell rc files.

Before the first release, [build from source](docs/development.md). For a private release,
use an authenticated GitHub CLI (`gh auth login`):

```sh
gh api -H 'Accept: application/vnd.github.raw' repos/yuandrk/okt/contents/install.sh | sh
```

For a public release:

```sh
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/yuandrk/okt/main/install.sh | sh
```

**For a pinned install**, use a reviewed copy of `install.sh` instead of piping a script
from `main`. Get the tag and the SHA-256 of **`SHA256SUMS`** out of band from the
release's GitHub Actions job summary or a trusted record, not from the release assets.
Replace both placeholders:

```sh
OKT_VERSION=vX.Y.Z OKT_MANIFEST_SHA256='<64 lowercase hex characters>' sh install.sh
```

The installer verifies the manifest before using it to check the binary. A version
alone does not prevent substitution. See the [release trust model](docs/releases.md#release-authenticity-and-trust-model).

<details>
<summary>Installer options, uninstall, manual download, build from source</summary>

Options (environment variables): `OKT_VERSION=v1.0.0` (default: latest), `OKT_INSTALL_DIR=DIR`,
`OKT_NO_BANNER=1`, and `OKT_INSTALL_FROM=DIR` for an offline install from a directory with the
binary and `SHA256SUMS` (for example `dist/` from `make dist`; needs `OKT_VERSION`). The installer
targets releases with `okt_<tag>_<os>_<arch>` assets.

Without authenticated `gh`, online installation requires `curl` or a `wget` with
`--https-only` and `--max-redirect=0`. The installer refuses insecure redirects.

Uninstall: `rm ~/.local/bin/okt` (your profile in the config directory is separate).

Or download the binary for your OS and architecture (linux/darwin, amd64/arm64) from the GitHub
release and check its SHA-256 **before** running it:
[docs/releases.md](docs/releases.md#download-and-verify-a-binary).

Or build from source with Go (version from `go.mod`):

```sh
make build      # binary at ./okt
```

</details>

<details>
<summary>Shell completion</summary>

`okt completion <bash|zsh|fish|powershell>` prints a completion script for command and flag names.
It never contacts Okta. For example, for zsh:

```sh
echo 'source <(okt completion zsh)' >> ~/.zshrc   # then start a new shell
```

`okt completion <shell> --help` shows the setup for each shell.

</details>

## Quick start

```sh
okt init                                  # sign in after app setup
okt doctor                                # check credentials, scopes and API reads
okt user search 'ali'                     # find a user by name, email or login
okt user troubleshoot alice@example.com   # inspect recent sign-in failures
okt user access alice@example.com         # list assigned apps
okt access check alice@example.com Slack  # check one app for blockers
okt user timeline alice@example.com       # review recent events
```

## Sign in

Choose one:

- **Browser sign-in** on a workstation, no API token needed. An Okta admin first prepares an app
  once; then run `okt init` and, when the session expires, `okt login`. One sign-in serves every
  read command. See [docs/browser-login.md](docs/browser-login.md).
- **API token** for CI and scripts: set `OKTA_ORG_URL` and `OKTA_API_TOKEN` (see `.env.example`).
  When either variable is set, it wins over the browser session. Use a token with the least
  privilege you can, such as a read-only admin role.

`okt config` validates the configuration and never prints the token. Never paste tokens into a chat
or prompt; keep them in your environment or secret store.

<details>
<summary>Several orgs (profiles)</summary>

Keep one sign-in per org with named profiles: `okt init --profile prod`, then
`okt user get alice --profile prod` (or set `OKTOOL_PROFILE=prod`; the flag wins). Without a
selection the `default` profile is used. Text output starts with `Org: <url> (profile <name>)` so
you always see which org answered; `okt config --all` lists the profiles. A profile cannot be
combined with `OKTA_ORG_URL`/`OKTA_API_TOKEN`.

</details>

<details>
<summary>Defaults file (<code>config.yaml</code>)</summary>

To type less, put defaults in `config.yaml` in the okt config folder (macOS
`~/Library/Application Support/oktool/`, Linux `~/.config/oktool/`):

```yaml
output: json   # text or json (csv, mermaid and tree cannot be a default)
since: 7d      # default --since for log queries, including user troubleshoot
profile: prod  # default --profile
```

A flag always wins, then `OKTOOL_PROFILE`, then the file. A profile from the file never conflicts
with `OKTA_ORG_URL`/`OKTA_API_TOKEN` (the token wins). A broken file is a tool error (exit 2,
`INVALID_CONFIG`); `okt config` shows the path and the effective defaults and `describe` ignores the
file. See [docs/configuration.md](docs/configuration.md).

</details>

## Commands

### Access

| Question | Command | Details |
|---|---|---|
| Which users match part of a name, email or login? | `okt user search <text>` | [user-search.md](docs/user-search.md) |
| Where should I start when a user can't sign in? | `okt user troubleshoot <user>` | [user-troubleshoot.md](docs/user-troubleshoot.md) |
| Which apps are assigned directly or through groups? | `okt user access <user>` | [user-access.md](docs/user-access.md) |
| Check one app for access blockers (optional `--policies` evidence) | `okt access check <user> <app>` | [Access check](docs/why.md) |
| Who is this user, and in which groups? | `okt user get <user>` | [user-get.md](docs/user-get.md) |
| Which MFA factors does a user have, FastPass hint? | `okt user factors <user>` | [user-factors.md](docs/user-factors.md) |
| Which devices does a user have, are they managed? | `okt user devices <user>` | [user-devices.md](docs/user-devices.md) |
| How do two users' groups differ? | `okt user diff <a> <b>` | [user-diff.md](docs/user-diff.md) |
| Who shares the most groups with a user (a lead, not proof of equal access)? | `okt user peers <user>` | [user-peers.md](docs/user-peers.md) |
| Who has admin roles? | `okt admins` | [admins.md](docs/admins.md) |

### System Log

| Question | Command | Details |
|---|---|---|
| Why did a user's sign-ins fail? | `okt logs failures --user <user>` | [logs.md](docs/logs.md) |
| Watch failed sign-ins live | `okt logs failures --user <user> --follow` | [logs.md](docs/logs.md#follow) |
| What changed for a user, and who did it? | `okt logs changes --user <user>` | [logs-changes.md](docs/logs-changes.md) |
| Which IPs failed to sign in as many different users (password spraying)? | `okt logs spray` | [logs-spray.md](docs/logs-spray.md) |
| What happened to a user recently (changes + failed sign-ins)? | `okt user timeline <user>` | [user-timeline.md](docs/user-timeline.md) |
| What is one System Log event, by UUID? | `okt event <uuid>` | [event.md](docs/event.md) |

### Users, apps and groups

| Question | Command | Details |
|---|---|---|
| Who is locked out / suspended / password expired right now? | `okt users --status LOCKED_OUT` | [users.md](docs/users.md) |
| Which active accounts last signed in to Okta more than 90 days ago? | `okt users stale --days 90` | [users-stale.md](docs/users-stale.md) |
| For which active accounts did the Factors API return no active factor? | `okt users no-mfa` | [users-no-mfa.md](docs/users-no-mfa.md) |
| Review old logins and missing active factor reports on the same page of active users | `okt audit --days 90` | [audit.md](docs/audit.md) |
| What is this app's label or ID? | `okt apps --search <text>` | [apps.md](docs/apps.md) |
| Who is assigned to an app? | `okt app members <app>` | [app-members.md](docs/app-members.md) |
| Which assigned users have no recorded Okta SSO to an app during the scanned window (license clean-up)? | `okt app unused <app> --days 30` | [app-unused.md](docs/app-unused.md) |
| Which apps have no visible user or group assignments? | `okt app orphaned` | [app-orphaned.md](docs/app-orphaned.md) |
| How is an app configured? | `okt app get <app>` | [app-get.md](docs/app-get.md) |
| What is the sign-in link of an app? | `okt app link <app>` | [app-link.md](docs/app-link.md) |
| Who is in a group? | `okt group members <group>` | [group-members.md](docs/group-members.md) |
| Which apps are assigned to a group? | `okt group apps <group>` | [group-apps.md](docs/group-apps.md) |
| Which groups does Okta report as having zero users? | `okt group empty` | [group-empty.md](docs/group-empty.md) |
| Who belongs to one of two groups but not the other? | `okt group diff <a> <b>` | [group-diff.md](docs/group-diff.md) |
| What evidence exists for how a user came to be in a group (evidence only, source stays unknown)? | `okt group source <user> <group>` | [group-source.md](docs/group-source.md) |
| Open it in the Admin Console | `okt open user\|app\|group <ref> --print` | [open.md](docs/open.md) |

### Setup

| Question | Command | Details |
|---|---|---|
| Browser session | `okt init`, `login`, `logout` | [browser-login.md](docs/browser-login.md) |
| Is okt set up and able to read? | `okt doctor` | [doctor.md](docs/doctor.md) |
| Who am I signed in as, which org and scopes? | `okt whoami` | [whoami.md](docs/whoami.md) |
| Is my configuration valid? | `okt config` | |
| Is a newer release available? | `okt update` | [Check only, no installation](docs/releases.md#check-for-a-newer-release) |
| Which commands, flags and codes exist? | `okt describe -o json` | [automation.md](docs/automation.md) |

Add `-o json` for machine-readable output; `user search`, `user access`, `group members`, `group apps`, `group empty`, `app members`, `app orphaned`, `app unused`, `users`, `users stale`, `users no-mfa` and `apps` also
export CSV (pages, or a non-paginated report for the scanned window for `app unused`); `user get` and `access check` print a Mermaid diagram with `-o mermaid` or a terminal tree with `-o tree`. `okt --help` and `okt <command> --help` show all flags.

## For scripts and AI agents

Use JSON for automation. A finding is a successful check (`ok: true`) with exit code 1.

```sh
okt access check alice@example.com Slack -o json
```

Example response (abridged):

```json
{"schema_version":"1","command":"access check","ok":true,"result":{"verdict":"BLOCKED"},"error":null}
```

- `--output json` prints exactly **one** JSON document to stdout, on success and on failure.
- Branch on the exit code and on `error.code` / `result.assessment.reasons[].code`, never on
  message text.
- `okt describe -o json` lists commands, flags, exit codes, errors and access check reason codes.
- Existing scripts using `okt why` keep `"command":"why"`. See [migration notes](docs/automation.md#json-contract).
- [`skills/oktool/SKILL.md`](skills/oktool/SKILL.md) teaches an AI agent (Claude, Codex, OpenCode,
  ...) to run okt safely; a test keeps it in sync with the CLI.

See [docs/automation.md](docs/automation.md) for the contract, credentials for agents, the agent
skill and an offline agent demo.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | OK |
| 1 | `access check` returned `BLOCKED` or `INCONCLUSIVE`, or a `doctor` check failed |
| 2 | Tool error: bad config, API failure, bad flags |

## Output

Text output is colored and bold only when stdout is a terminal. Pipes, scripts and tests get plain
text. Turn styling off with `--plain`, `NO_COLOR` (any non-empty value) or `TERM=dumb`. Errors on
stderr are styled only when stderr is a terminal. JSON and CSV are never styled; agents and scripts
should use `-o json`.

To diagnose a slow or failed command, add `--debug`:

```sh
okt access check alice@example.com Slack --debug -o json >result.json 2>debug.log
```

Look for `[DEBUG] app` lines to see how `okt` chose credentials and how far
it got: user lookup, app lookup, assignment check or evaluation. The
`[DEBUG] http` lines show Management API routes, timings and retries.
Review the **whole file** before sharing it: ordinary stderr metadata can
include IDs or cursors. See [Command diagnostics](docs/automation.md#command-diagnostics).

To see how many Management API requests a command attempted, add `--api-stats`:

```sh
okt users --status ACTIVE -o json --api-stats >users.json
```

The result stays in `users.json`. A JSON summary on stderr includes attempts,
HTTP 429 responses and transport failures. With CSV, `api_stats` joins the
existing metadata object. This measures one run, not the org's remaining quota.
See [API statistics](docs/automation.md#api-statistics) for the fields and examples.

To cap Management API attempts for one run, including pages and SDK retries:

```sh
okt admins --max-requests 50 --api-stats -o json
```

If the command needs a 51st attempt, `okt` stops before sending it and returns
`REQUEST_BUDGET_EXCEEDED` (exit 2). This is a [local request budget](docs/automation.md#request-budget),
not an Okta rate-limit response.

Add `--max-wait` to cap the **sum of scheduled retry delays**, not the
command's running time:

```sh
okt admins --max-requests 50 --max-wait 10s --api-stats -o json
```

If the next wait would exceed the [retry wait budget](docs/automation.md#retry-wait-budget),
`okt` stops with `WAIT_BUDGET_EXCEEDED` (exit 2) instead of retrying early.

## Documentation

- [SECURITY.md](SECURITY.md): supported release and private vulnerability reporting
- [docs/browser-login.md](docs/browser-login.md): browser sign-in, scopes, profiles, where things are stored
- [docs/configuration.md](docs/configuration.md): the defaults file (`config.yaml`)
- [docs/automation.md](docs/automation.md): JSON contract, agent skill, offline agent demo
- [docs/development.md](docs/development.md): building and testing
- [docs/releases.md](docs/releases.md): how releases are built, published and verified

## License

`okt` is licensed under the [Apache License 2.0](LICENSE).
