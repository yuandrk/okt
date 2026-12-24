# `okt doctor`

Check credentials, scopes and API read access. `okt doctor` is read-only: it
never opens a browser, never refreshes, saves or deletes the session, and never prints tokens or Okta data.

```sh
okt doctor        # text
okt doctor -o json
```

## Checks (in this order)

| Check | Meaning |
| --- | --- |
| `config` | Which credential would be used, as in `okt config`: `ssws_env` when `OKTA_ORG_URL` or `OKTA_API_TOKEN` is set (both must be valid), else `browser_session` if `okt init` saved a profile, else fail (`okt init` or set both variables). A damaged profile fails with the recovery steps of [browser-login.md](browser-login.md#recovery); a profile store that cannot be read (no user config directory, permissions) fails with `profile store unavailable`. |
| `session` | Browser mode only: `active` (with `expires_at`), `expired`, `missing`, `outdated`, `store_unavailable`. Skipped with an SSWS token. |
| `scopes` | Browser mode: the five baseline read scopes granted vs requested; lists the missing ones and the commands they block. The detail also says whether the optional `okta.policies.read` is granted; when it is not, it notes that `--policies` is unavailable. That note is informational and never fails the check, even when baseline scopes are missing. With an SSWS token it is `skipped` and says the token is not OAuth scope-limited: it has its owner's effective permissions, so use a dedicated read-only service identity. |
| `access:users` `access:groups` `access:apps` `access:logs` `access:roles` | One request with `limit=1` (no pagination) per area, proving the credential and the admin's role can read it. Browser mode skips an area whose scope was not granted. Skipped entirely when `config` or `session` failed. At most 5 requests. |

The terminal table shows `CHECK`, `STATUS` and `DETAILS`. `PASS` means the
check succeeded, `FAIL` identifies a problem to fix, and `SKIP` means the
check did not run. For example, a missing scope can cause a `FAIL` on
`scopes` and a `SKIP` on the corresponding read probe. `RESULT` summarizes
readiness, not user access. `FIXES` lists the suggested actions by check.

In JSON each check is `{name, status: ok|fail|skipped, detail, fix}` (`expires_at` on `session`).
A successful probe only proves that this read is permitted. A 2xx answer counts as `ok` even if
its single item is not understood.

- `FORBIDDEN`: Okta refused the read (HTTP 403). This alone does not identify the cause. If your
  commands need that area, check the role and request only the minimum read access needed.
  A failed probe for an unused area still causes exit 1; do not widen access just to pass it.
- `UNAUTHORIZED`: run `okt login` or check `OKTA_API_TOKEN`. The remaining areas are skipped.
- `RATE_LIMITED` / `OKTA_API_ERROR`: see the code in `detail`.

## Expiry warning (stderr)

When the active browser session expires in strictly less than 10 minutes, `okt doctor` writes one
line to **stderr** (text and JSON alike), for example:

```text
warning: browser session expires in 7m; run `okt login` to renew it.
```

With a named profile the command is `okt login --profile <name>`. No warning for an SSWS token, an
expired, missing or outdated session, or 10 minutes or more left; the 30-second expiry skew
already counts a nearly expired session as expired. The warning makes no extra request or change,
and stdout, the JSON shape and the exit code are unchanged. Scripts that parse stdout are not
affected; to check expiry programmatically, read `expires_at` (`session` check) instead of parsing stderr.

## Exit codes

- 0: every check is `ok` or `skipped`.
- 1: some check failed. Reporting problems is doctor's job, so `MISSING_CONFIG` and the like are findings here.
- 2: `okt` itself failed (bad flags, interruption or timeout, including while loading the profile or keyring: `CANCELLED`; internal error).

A browser session needs no fixed scope for `doctor`: each probe may only use the scope of its own area, and
only if the session holds it.

## JSON

```json
{"schema_version":"1","command":"doctor","ok":true,"result":{"ok":false,"auth_mode":"browser_session","checks":[
 {"name":"config","status":"ok","detail":"browser_session, org https://dev-123.okta.com"},
 {"name":"session","status":"ok","detail":"active","expires_at":"2030-01-02T03:04:05Z"},
 {"name":"scopes","status":"fail","detail":"missing okta.roles.read; blocks: admins; optional okta.policies.read not granted (--policies unavailable); optional okta.devices.read not granted (user psso unavailable)","fix":"ask the Okta admin to grant okta.roles.read to the okt app, then run `okt login`"},
 {"name":"access:users","status":"ok","detail":"read ok"},
 {"name":"access:roles","status":"skipped","detail":"scope not granted"}]}}
```

(`result.ok` is false when any check failed; the envelope's own `ok` only says the command ran.)
