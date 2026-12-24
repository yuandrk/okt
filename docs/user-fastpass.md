# `okt user fastpass`

> **Experimental since v1.1.0.** Tested only with synthetic data, not on a live Okta org.
> Confirm findings in the Okta Admin Console before acting on them.
> Output may change in a minor release.

Read-only answer to "does FastPass work for this user, and if not, where does it
stop?".

```sh
okt user fastpass <user> [--since 7d] [-o json]
```

`<user>` is resolved exactly as in `user get`. `--since` is at most 7 days.
Scopes: `okta.users.read` and `okta.logs.read`.

## How FastPass works

Okta Verify creates a key on the device when the user adds their account. At
sign-in Okta sends a challenge, Okta Verify signs it with that key, and Okta
checks the signature. So FastPass needs three things, and the command shows each:

1. a FastPass factor on the user (`factors[]`, type `signed_nonce`);
2. an enrolled, `ACTIVE` device (`devices[]`);
3. successful sign-ins with it (`usage`, System Log factor `SIGNED_NONCE`).

## Output

| `status` | Meaning |
| --- | --- |
| `working` | The newest FastPass event read succeeded. |
| `failing` | The newest FastPass event read did not succeed. |
| `not_used` | A FastPass factor is reported, but no FastPass event was read. |
| `not_reported` | Neither a factor nor an event was read. This does not prove FastPass is not enrolled. |

| `usage` field | Meaning |
| --- | --- |
| `successes`, `problems` | FastPass events in the window. `problems` is every outcome except `SUCCESS`. |
| `last_success`, `last_problem` | Newest event of each kind: time, app, device, reason and `event_id` for [`okt event`](event.md) |
| `other_factors[]` | Successful verifications with other factors, for example when users fall back to push |
| `truncated` | Only the newest 100 MFA events were read, so counts are lower bounds |

`factors_truncated` and `devices_truncated` cover the other two lists.
`next_checks[]` suggests what to look at next. A completed run exits 0 whatever
it observed.

## Limits

- Okta does not guarantee the log field that names the factor. If it changes,
  FastPass events are counted in `other_factors`, possibly as `unknown`.
- The log does not show attempts that never reached Okta, for example when Okta
  Verify was not running. On a Mac, check with [`okt mac status`](mac-status.md).
- For Platform SSO and Desktop MFA use [`okt user psso`](user-psso.md) and
  [`okt logs device-access`](logs-device-access.md).
- Requests: the user, factors, devices and one page of logs. More only when Okta
  splits the result into pages.
