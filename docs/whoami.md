# `okt whoami`

One short answer: which profile, which org, signed in as whom, which scopes, when the session
expires. Safe for agents: non-interactive, never opens a browser, never refreshes, saves or deletes
the session, never prints a token.

```sh
okt whoami
okt whoami -o json --profile prod
```

```text
alice@example.com (00u1abc), Alice A on https://acme.okta.com, profile prod, browser session expires in 23m
scopes: okta.logs.read okta.users.read okta.groups.read okta.apps.read okta.roles.read
```

## What it reports

- **Local, no network** (same logic as `config`): `auth_mode` (`browser_session` or `ssws_env`),
  `profile`, `org_url`, `session` (`active`, `expired`, `missing`, `outdated`, `store_unavailable`),
  `expires_at`, granted `scopes`. `--profile`/`OKTOOL_PROFILE` and the env conflict rule behave as in
  other commands.
- **Identity, one request**: `GET /api/v1/users/me` with the saved session (browser) or the API
  token (SSWS, the token acts as its admin). Result `identity: {id, login, display_name, status}`.

## Identity is best effort

Okta documents `/users/me` as the current user, but not which admin scope authorizes it for an OAuth
access token. `okt` treats it as best effort: on a refusal (`UNAUTHORIZED`, `FORBIDDEN`,
`NOT_FOUND`, `RATE_LIMITED`, or another HTTP error answer from Okta) `identity` is `null` and `identity_unknown_reason` carries the code;
the command still exits 0. Errors without an Okta response (network failure, undecodable answer, interruption) are tool errors: exit 2 with the normal error envelope. The call is behind the scope guard: it needs `okta.users.read`, and the
token can reach no other endpoint. Without that scope no request is made
(`INSUFFICIENT_SCOPE`). An expired, missing or outdated session makes no request either
(`LOGIN_REQUIRED`, with a `fix` such as `okt login --profile prod`).

## JSON `result`

`{auth_mode, profile, org_url, session, expires_at, scopes, identity|null, identity_unknown_reason, fix}`
(`profile`, `session`, `expires_at` only in browser mode; `identity_unknown_reason` and `fix` only
when something is unknown or to be fixed).

## Expiry warning (stderr)

When the active browser session expires in strictly less than 10 minutes, `okt whoami` writes one
line to **stderr** (text and JSON alike), for example:

```text
warning: browser session expires in 7m; run `okt login` to renew it.
```

With a named profile the command is `okt login --profile <name>`. No warning for an SSWS token, an
expired, missing or outdated session, or 10 minutes or more left; the 30-second expiry skew
already counts a nearly expired session as expired. The warning makes no extra request or change,
and stdout, the JSON shape and the exit code are unchanged. Scripts that parse stdout are not
affected; to check expiry programmatically, read `expires_at` (`result`) instead of parsing stderr.

## Exit codes

- 0: the local part was read, even if the session expired or the identity is unknown (whoami
  reports; [doctor](doctor.md) diagnoses).
- 2: nothing is configured (`MISSING_CONFIG`, as `config`), a damaged profile, bad flags, or
  interruption.
