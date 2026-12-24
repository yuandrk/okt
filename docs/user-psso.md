# `okt user psso`

> **Experimental since v1.1.0.** Tested only with synthetic data, not on a live Okta org.
> The response format comes from Okta's OpenAPI specification.
> Output may change in a minor release.

Read-only answer to "on which computers is this user enrolled in Platform SSO
or Desktop MFA, in which mode, and when did it last work?".

```sh
okt user psso <user> [-o json]
```

`<user>` is resolved exactly as in `user get`.

## Before you start

The command needs `okta.users.read` and the optional scope `okta.devices.read`,
which `okt` never requests by default. An Okta admin grants it to the okt app,
then a human runs once:

```sh
okt login --add-scope okta.devices.read
```

Okta marks `GET /api/v1/devices/{id}/os-accounts` as Early Access. Where it is
unavailable the command fails with `OKTA_API_ERROR` and says so.

## Output

`user_id`, `login`, `devices[]`, `other_devices` (enrolled devices that are not
macOS or Windows, not checked) and `truncated`.

Per device: `id`, `display_name`, `platform`, `os_version`, `status`, `managed`,
`accounts[]`, `other_accounts` and `accounts_truncated`. An account is a local OS
account Okta links to this user: `id`, `username`, `status`, `last_seen` and
`enrollments[]`. Accounts of other people are only counted.

| Enrollment field | Meaning |
| --- | --- |
| `type` | `platform_sso` or `desktop_mfa` |
| `status` | `ACTIVE`, `SUSPENDED`, `REVOKED` or `DELETED`, as Okta sends it |
| `authentication_method` | `PASSWORD` is Desktop Password Sync, `SECURE_ENCLAVE` is the passwordless key |
| `last_authenticated` | last successful authentication with this enrollment |

## Limits

- No enrollment means Okta reports none. It does not show whether the Mac has a
  Platform SSO profile. On the Mac, run
  [`okt mac status`](mac-status.md).
- To see why an enrollment failed, use [`okt logs device-access`](logs-device-access.md).
- Requests: the user, their devices, then one per computer, at most 10
  computers. `truncated` is true when more devices exist.
