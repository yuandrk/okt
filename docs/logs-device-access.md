# `okt logs device-access`

> **Experimental since v1.1.0.** Tested only with synthetic data, not on a live Okta org.
> Confirm findings in the Okta System Log before acting on them.
> Output may change in a minor release.

Read-only answer to "why did FastPass, Platform SSO or Desktop MFA not work for
this user?". One user, one bounded System Log query, a fixed allowlist of event
types, newest first.

```sh
okt logs device-access --user <login|Okta user ID> [--since 24h] [--limit 20] [--outcome problem] -o json
```

| Flag | Default | Rule |
| --- | --- | --- |
| `--user` | none | required; login or Okta user ID of a user that **exists** |
| `--since` | `24h` | whole days (`7d`) or a Go duration (`24h`), positive, at most `7d` |
| `--limit` | `20` | `1`..`100` |
| `--outcome` | `problem` | `problem` is every outcome except `SUCCESS`; `all` adds successes |

## How the features relate

- **Okta FastPass** signs the user in to apps with a key that Okta Verify keeps
  on the device. The System Log calls its factor `SIGNED_NONCE`.
- **Okta Device Access** brings Okta to the computer's own sign-in. Platform SSO
  and Desktop MFA are parts of it.
- **Platform SSO** (macOS) either syncs the local password with Okta or uses a
  Secure Enclave key. Its registration also enrolls the user in FastPass.
- **Device-Bound SSO** lets the sign-in to the computer satisfy app sign-ins.

## Covered event types

Names are from the [Okta event-type catalog](https://developer.okta.com/docs/reference/api/event-types/).

| `area` | `event_type` | `action` |
| --- | --- | --- |
| `FASTPASS` or `MFA` | `user.authentication.auth_via_mfa` | `VERIFY` |
| `OKTA_VERIFY` | `device.enrollment.create` | `DEVICE_ENROLL` |
| `OKTA_VERIFY` | `device.user.add` / `.remove` | `ACCOUNT_ADD` / `ACCOUNT_REMOVE` |
| `PLATFORM_SSO` | `device.platform_sso.enrollment.create` | `ENROLL` |
| `PLATFORM_SSO` | `device.platform_sso.authentication` | `AUTHENTICATE` |
| `PLATFORM_SSO` | `device.platform_sso.keys.register` | `KEYS_REGISTER` |
| `DESKTOP_MFA` | `device.desktop_mfa.enrollment.create` | `ENROLL` |
| `DESKTOP_MFA` | `device.desktop_mfa.recovery_pin.generate` | `RECOVERY_PIN` |
| `DESKTOP_MFA` | `device.desktop_mfa.device_logout.started` / `.completed` | `LOGOUT_START` / `LOGOUT_COMPLETE` |
| `DEVICE_SESSION` | `user.device_session.start` / `.end` | `START` / `END` |

`auth_via_mfa` covers every authenticator. `area` is `FASTPASS` only when the
event's `factor` is `SIGNED_NONCE`. A sign-in through Desktop MFA is usually an
`MFA` or `FASTPASS` event whose `app` is the Desktop MFA app.

## Output

Result: `user_id`, `outcome`, `since`, `until`, `events` (never `null`),
`truncated`. Per event: `event_id` (pass it to [`okt event`](event.md)),
`published`, `event_type`, `area`, `action`, `outcome`, `reason` and, when Okta
recorded them, `factor`, `app {id, name}` and `device {id, name}`. Strings are
sanitized and length-capped. `factor` is the only `debugContext` field read.

## Limits

- An empty list does not prove that nothing failed. MDM profiles, the SSO
  extension, local logs and anything the Mac did not send to Okta are not
  visible. On the Mac, start with `app-sso platform -s`.
- The user must be the event's actor or a target. Failures recorded before Okta
  identified the user are not listed.
- `UNANSWERED` can also appear next to a sign-in that succeeded.
- Okta does not guarantee `debugContext` fields. If `factor` is missing, a
  FastPass event reads as `MFA`.
- The deprecated `device.password_sync.*` events are not read;
  `device.platform_sso.*` replaces them.

## Cost and auth

Two requests: the user lookup and one System Log page. Extra pages are read
only when Okta returns short pages, up to 10 in total, then `LOG_PAGE_LIMIT`.
Scopes: `okta.logs.read` and `okta.users.read`, both requested by default.
