# Browser sign-in for every read command

`okt init` and `okt login` let a person on a workstation sign in through
the browser once, so every read command works without an API token
(`OKTA_API_TOKEN`). CI and scripts are unchanged: they keep using the
environment variables, which always win.

Sign-in is not guaranteed to succeed: your org's policies, SSO and MFA decide.
Nothing here changes anything in Okta (`read_only` means no Management API
mutations; `init`/`login`/`logout` do write local state, see below).

## One-time setup by an Okta admin

`okt` does not create or change anything in Okta. An admin prepares an app:

1. **Applications → Create App Integration → OIDC → Native application.**
   Public client: no client secret.
2. Grant type **Authorization Code** (PKCE is always used). Do not enable
   Refresh Token.
3. **Sign-in redirect URI**, exact match: `http://127.0.0.1:8765/callback`
   (numeric loopback, port 8765, not `localhost`).
4. **Okta API Scopes:** grant exactly these five read-only scopes to the app
   (org authorization server). No `.manage` scope is needed or requested:

   | Scope | Used by |
   | --- | --- |
   | `okta.logs.read` | `logs failures`, `logs changes`, `logs device-access`, `user troubleshoot`, `user fastpass`, `app unused`, `event` (System Log) |
   | `okta.users.read` | users, their groups and MFA factors: `audit`, `users --status`, `users stale`, `users no-mfa`, `user search`, `user get`, `user access`, `user troubleshoot`, `user fastpass`, `user diff`, `access check`, `logs changes`, `logs device-access`, and the admin's login and status in `admins` |
   | `okta.groups.read` | `group members` (also `--snapshot`), `group diff`, `group apps`, `group empty` |
   | `okta.apps.read` | `user access`, `app members`, `app orphaned`, `app unused`, `access check` (apps, assignments, app groups) |
   | `okta.roles.read` | `admins` (role assignees and their roles) |
5. **Assignments:** assign the app to the people who will sign in.
6. The scopes are only a ceiling: the person must also hold an admin role that
   can read what they ask for (users, groups, apps, roles, System Log; for
   example Read-only administrator), otherwise requests fail with `FORBIDDEN`.

Give them the org URL (`https://your-org.okta.com`, no path) and the app's
client ID (not secret).

## Use

```sh
okt init          # prompts for org URL and client ID, opens the browser
okt user get alice@example.com
okt login         # when the session expired or is old (LOGIN_REQUIRED)
okt config        # shows auth_mode, session state and expiry
okt logout        # forget the local session; the profile stays
```

`init --org https://your-org.okta.com --client-id <id>` skips the prompts.

### Optional scopes

Two read-only scopes are never requested by default:

| Scope | Needed only by |
| --- | --- |
| `okta.policies.read` | [`okt access check --policies`](why.md#policy-simulation---policies-opt-in) |
| `okta.devices.read` | [`okt user psso`](user-psso.md) |

To opt in, the admin grants the scope to the app, then a human runs once:

```sh
okt login --add-scope okta.policies.read
okt login --add-scope okta.devices.read
```

Only these values are accepted, one per run; `okt init` takes the flag too.
Each opt-in uses a separate scope set (profile `version` 3 for policies only, 4
with devices) and a separate secure-store entry, so the default profile file, its
secure-store key and its sessions stay byte for byte as they were. An `okt`
release that does not know a scope set rejects that profile. Later plain
`okt login` keeps every opt-in, and `okt init` without the flag saves the default
scope set again. If Okta grants only part of the request the granted subset is
recorded (the sign-in prints a note naming the missing scope); a scope nobody
requested fails the sign-in. Without the opt-in, the command that needs the scope
fails with `INSUFFICIENT_SCOPE` before any Okta call, and every other command is
unaffected.

### Scopes, `INSUFFICIENT_SCOPE` and upgrading

Each command declares the scopes it needs (`okt describe -o json`,
`commands[].required_scopes`, plus `conditional_scopes` for flags such as `access check --policies`); `okt` checks them against the scopes the session
was granted (shown by `okt config` as `granted_scopes`, non-secret) **before
any request**, and a command's token can only reach the endpoints in its own
scope list. A session lacking a scope fails with `INSUFFICIENT_SCOPE` (exit 2,
the message names the scope): ask the Okta admin to grant it to the app, then
run `okt login`.

If you signed in with an older release (logs-only), that session is never used
for the new commands: they fail with `LOGIN_REQUIRED` (`okt config` shows
`session: outdated`). Just run `okt login`: it upgrades the saved profile to
the new scope set in place (same org and client, no `init` needed), and removes
the old session entry. The admin must have granted the five scopes to the app
first, otherwise the sign-in fails (`LOGIN_FAILED`) and the old profile stays
as it was.
`init` saves anything only after a successful sign-in; a failed attempt leaves
a previous profile and session untouched.

Both commands need a terminal (stdin, stdout and stderr) and text output. With
`--output json`, without a TTY, or with an explicit `CI` variable (anything
except empty/`0`/`false`, even under a PTY) they exit 2 with `INTERACTIVE_REQUIRED` and do nothing: no
browser, no keychain access.

If you see `INTERACTIVE_REQUIRED`, open a separate terminal window outside CI.
Run `okt init --output text` or `okt login --output text` directly, keeping any
profile or scope flags. Avoid agent tools, `!` shortcuts and shell pipelines.

While `okt` waits for you (prompts, browser), Ctrl+C cancels cleanly.

## Profiles (several orgs)

One sign-in per org: add `--profile <name>` (or set `OKTOOL_PROFILE`; the flag
wins) to any command. Names are 1-32 characters of `a-z`, `0-9`, `_`, `-`,
starting with a letter or digit. No selection means the profile `default`.

```sh
okt init --profile prod --org https://prod-org.okta.com --client-id <id>
okt login --profile prod
okt access check alice@example.com Slack --profile prod
okt logout --profile prod     # deletes only that session
okt config --all              # lists saved profiles and their session state
```

- `default` keeps the original file (`profile.json`) and secure-store entry, so
  existing sign-ins keep working with no migration. A named profile lives in
  `profiles/<name>.json` next to it (same permissions) and its secure-store
  entry name includes the profile, so two profiles never share or overwrite a
  session, even for the same org and client.
- Every read command prints `Org: <org-url> (profile <name>)` (or
  `(OKTA_ORG_URL)` in token mode) as the first line of text output. JSON, CSV
  and `--snapshot` output are unchanged.
- `LOGIN_REQUIRED` hints and `doctor` fix lines include `--profile <name>` for a
  named profile.
- `--profile`/`OKTOOL_PROFILE` together with `OKTA_ORG_URL` or `OKTA_API_TOKEN`
  is a `USAGE` error: the selection is never silently ignored.
- `config --all` never calls Okta. It continues listing profiles and reports
  a damaged file or a refused directory as `session=invalid_profile` for
  that entry. Run `okt config --profile <name>` to see the specific error.

## What happens

- Okta **org** authorization server: `/oauth2/v1/authorize` and
  `/oauth2/v1/token` on your validated https org origin. Authorization code
  with PKCE (S256), fresh random `state`. Exactly the five read scopes above: no
  `.manage` scope, no `openid`, no `offline_access`, no refresh token, no client secret.
- `okt` listens on `127.0.0.1:8765` before opening the browser and accepts
  exactly one `GET /callback` with the right host and `state`. If the port is
  busy, sign-in fails (`LOGIN_FAILED`). The wait is limited to 5 minutes.
  macOS uses `/usr/bin/open`. Linux and BSD look up `xdg-open` on `PATH`
  because its install location varies; use a trusted `PATH`. The sign-in URL
  is never printed or logged. On a host without a browser (SSH), use the CI
  variables instead.
- The token response must be a Bearer token with a bounded positive lifetime,
  no refresh token. If it reports `scope`, that must be a non-empty subset of the
  five requested scopes (any extra scope fails the sign-in) and exactly those
  are recorded as granted; if Okta omits it, the requested set is recorded
  (RFC 6749 5.1). The token request never follows redirects.
- Typically the session lasts about an hour (set by your org policy). There is
  no automatic renewal.

## Where things are stored

| What | Where |
| --- | --- |
| org, client ID, requested scope set (not secret) | `profile.json` (named profiles: `profiles/<name>.json`) (version 2; version 1 = logs-only, upgraded by `login`) in the user config dir, e.g. `~/Library/Application Support/oktool/` or `~/.config/oktool/`, mode 0600, written atomically |
| access token, expiry and granted scopes | **OS secure store only**: macOS Keychain, Linux Secret Service (GNOME Keyring/KWallet). The entry name derives from org, client ID and scope set, so an old logs-only entry is never read as a current one |

On macOS and Linux, the directory containing the profile (`oktool` for the
default, `profiles` for a named profile) must belong to your user, must not
be a symlink and must not allow group or other writes. If you get
`LOCAL_STORE_ERROR`, verify the owner and path before removing group and
other write permissions with `chmod go-w` on that directory. `okt` creates
new directories with mode 0700 and does not change existing permissions.
The check covers the immediate directory only. Keep its parents trusted,
including `oktool` when using named profiles.

`okt` calls the platform tool directly, with a 30 s limit per call and Ctrl+C
support; a stuck call is killed and waited for, never left running:

- macOS: `/usr/bin/security` (always present).
- Linux: `/usr/bin/secret-tool`. **Prerequisite:** install `libsecret-tools`
  (Debian/Ubuntu) or `libsecret` (Fedora/Arch) and run a Secret Service
  provider with an unlocked keyring. No D-Bus session (SSH/headless) means no
  sign-in: use the CI variables.
- Secrets go to the tool on stdin only, never argv. Other platforms are not
  supported. Access tokens must be RFC 6750 bearer tokens (opaque, not
  necessarily JWTs) of at most 2048 bytes.
- After writing, `okt` reads the entry back; a mismatch or backend error fails
  the sign-in and restores the previous entry.

There is no plaintext fallback. If the secure store is unavailable or locked,
`init`/`login` stop before opening the browser or fail cleanly
(`LOCAL_STORE_ERROR`). Tokens never appear in arguments, logs, errors or
output. `logout` is idempotent: it reports "signed out locally" and whether a session
existed; it does not revoke the token in Okta (it simply expires). On Linux,
`secret-tool clear` may not report whether an entry existed, so `session_existed`
can be `true` even when nothing was stored.

The secure store keeps the token off disk in plaintext; it is not isolation from
your own account. The macOS entry is created through `/usr/bin/security`, and an
unlocked Secret Service collection is readable by your user session, so other
processes running as you can read this short-lived read-only token.

## Recovery

A damaged or unreadable profile file is never overwritten silently: `init`
and `login` stop with `INVALID_CONFIG`. Delete that profile's file (it holds
no secret): `profile.json` for the default profile, `profiles/<name>.json` for a
named one (never the other profiles' files), and run `okt init` again
(`okt init --profile <name>` for a named profile). If the config directory cannot be
written, they stop with `LOCAL_STORE_ERROR` before opening the browser.

## Which credentials win

1. If `OKTA_ORG_URL` or `OKTA_API_TOKEN` is set at all (**even to an empty
   value**), the environment is the
   only source. A missing or invalid half is an error (`MISSING_CONFIG` /
   `INVALID_CONFIG`); a saved session is never combined with it, and its org
   is never mixed with environment values.
2. Otherwise every read command uses the saved session if it is valid and was
   granted the command's scopes (`INSUFFICIENT_SCOPE` if not).
3. Otherwise exit 2: `LOGIN_REQUIRED` (profile exists, session
   expired/missing, or saved by an older release) or `MISSING_CONFIG` (nothing
   configured). Human text output hints to run `okt login`.

`okt describe -o json` lists `auth_modes` with their commands. `okt config` shows which credential would be chosen and never prints a secret; it is
not a readiness check (the session may be expired or lack a scope). Reading the session state may read the
keychain (it never writes).

## Limits

- Browser sessions are read-only by scope. `access check` reads factors with
  `okta.users.read` (OpenAPI `listFactors`), so it works in a session; the
  admin role of the signed-in person still decides what Okta returns.
- Windows is not supported.
- The macOS and Linux tool invocations are covered by fake-runner tests only; they were not run against a real Keychain or Secret Service.
- Custom authorization servers (`/oauth2/default`) are not used.
