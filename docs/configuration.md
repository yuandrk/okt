# Defaults file (`config.yaml`)

An optional file with defaults, so you type less. It never holds secrets.

## Location

`config.yaml` in the okt config directory, next to `profile.json`:

| OS | Path |
|----|------|
| macOS | `~/Library/Application Support/oktool/config.yaml` |
| Linux | `~/.config/oktool/config.yaml` (or `$XDG_CONFIG_HOME/oktool/`) |

`okt config` prints the exact path (`defaults_file`) and the effective
defaults (`defaults`: `output`, `since`, `profile`), in text and in JSON. A
missing file is normal: built-in defaults apply.

## Format

YAML with exactly these optional keys, all plain strings:

```yaml
output: json   # text | json. csv is not allowed as a default.
since: 7d      # whole days (7d) or a Go duration (90m, 24h); positive, at most 7d
profile: prod  # a valid profile name (a-z, 0-9, _ or -)
```

- `output` applies to every command except `init` and `login` (they stay text).
- `since` becomes the default `--since` of `logs failures`, `logs changes`,
  `logs device-access`, `user timeline` and `user troubleshoot` (built-in: `24h`), and
  `user fastpass` (built-in: `7d`). Their maximum (7d) still applies; a larger
  value in the file is an error.
- `profile` selects the default saved sign-in for read commands, `config` and `doctor`. `init`, `login` and `logout` ignore it (they write or delete local state): they act on the default profile unless `--profile`/`OKTOOL_PROFILE` is given. If that profile has no saved sign-in, the error says so (`profile prod (from config.yaml) has no saved sign-in; run `okt init --profile prod``, `MISSING_CONFIG`).

Strict: unknown keys, duplicate keys, wrong types, invalid values, a second YAML
document, a symlink, a non-regular file or a file over 8 KiB are errors.

## Precedence

1. an explicit flag (`-o`, `--since`, `--profile`)
2. the environment (`OKTOOL_PROFILE`)
3. `config.yaml`
4. the built-in default (`text`, `24h`, `default`)

A profile that comes from the file is not an explicit selection: when
`OKTA_ORG_URL`/`OKTA_API_TOKEN` are set, the environment wins silently (CI keeps
working). Only `--profile` or `OKTOOL_PROFILE` together with those variables is a
USAGE error. `--help` and `describe` keep showing the built-in defaults.

## Errors

A broken file makes every command except `config`, `doctor`, `describe`, `help` and `completion` exit
2 with `INVALID_CONFIG`. The message names the file and the key, never the value.

- `okt config` reports the same error and the file path.
- `okt doctor` adds a `defaults` check (only when the file exists): `ok`, or
  `fail` with the problem; it never stops the other checks.
- `okt describe` ignores the file entirely: its output is identical with or
  without it.

## For agents

A local file may change defaults and may select a profile, that is, the org the
data comes from. Always pass `-o json` and the needed `--profile` explicitly,
and read `okt config -o json` (`org_url`, `profile`) before reporting which
org answered. Data envelopes do not carry the org.

Usage errors raised before flags are parsed (an unknown command, a bad flag) are
printed as text even with `output: json` in the file, because the file is read
only once a command has been found. Pass `-o json` explicitly in scripts.

## Credentials and least privilege

`config.yaml` holds no secrets. For CI, `OKTA_ORG_URL` + `OKTA_API_TOKEN` select an SSWS API token:

- Create the token from a dedicated, non-personal read-only service identity, not a person's account
  and never Super Admin. Assign the minimum read-only admin role(s), scoped to the task and the
  resources needed. No single role is guaranteed to cover every command; run `okt doctor` to see
  which areas the identity can read.
- An SSWS token is not OAuth scope-limited: it inherits its owner's effective permissions. `okt` is
  read-only by design but does not narrow the token's permissions. The only non-GET Management API
  request is policy simulation (`POST /api/v1/policies/simulate`), which does not change Okta.
  Browser sign-in (`okt init` or `okt login`) uses OAuth scopes instead.
- `okt doctor` skips the `scopes` check for SSWS. Its access probes do not verify that the token
  is read-only. Do not grant extra access just to pass a probe for an area your job does not use.

See [automation.md](automation.md) for the CI details.
