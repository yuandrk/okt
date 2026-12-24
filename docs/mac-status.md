# `okt mac status`

> **Experimental since v1.1.0.** Run only on a Mac without Platform SSO. The parser for a
> registered Mac follows a published sample from another identity provider, so
> compare the result with `app-sso platform -s`.
> Output may change in a minor release.

Read-only answer to "is Platform SSO registered on this Mac, in which mode, and
is Okta Verify there?".

```sh
okt mac status [-o json]
```

Run it on the Mac you are troubleshooting, as the affected user. It makes no
Okta request, needs no sign-in or `sudo` and changes nothing. On other systems it
fails with `USAGE`.

## Output

| Field | Meaning |
| --- | --- |
| `macos_version` | `sw_vers -productVersion` |
| `okta_verify` | `installed`, `version`, `running` for `/Applications/Okta Verify.app`. A missing `running` means it could not be checked. |
| `platform_sso` | Selected fields of `app-sso platform -s`, see below |
| `managed_preferences[]` | Whether MDM placed the Okta preference files `com.okta.mobile`, `com.okta.mobile.auth-service-extension` and `com.okta.deviceaccess.servicedaemon` (Desktop MFA) on this Mac |
| `problems[]` | `code`, `detail` and the `next` step. Exit code 1 when not empty. |

| `platform_sso.state` | Meaning |
| --- | --- |
| `not_reported` | macOS reports no configuration: no MDM profile applies, or registration never started. Not a problem by itself. |
| `device_not_registered` | A configuration exists, but device registration is not complete. |
| `user_not_registered` | The device is registered, this macOS user is not. |
| `needs_attention` | The user is registered, but its state is not normal. See `user_state`. |
| `registered` | Device and user are registered. |
| `unreadable` | `app-sso` is missing or its output was not understood. |

`method` is `PASSWORD` (Desktop Password Sync) or `SECURE_ENCLAVE`
(passwordless key). `app-sso` also prints certificates, key data and account
names. `okt` never prints those.

## Limits

- Apple does not document the `app-sso` output as a stable format. When a needed
  field is missing the state is `unreadable`, never a guess.
- `registered` describes this Mac, not Okta. Compare it with
  [`okt user psso`](user-psso.md), and look for failures with
  [`okt logs device-access`](logs-device-access.md).
- Log files are not read. Okta Verify writes them in
  `~/Library/Group Containers/B7F62B65BN.group.okta.macverify.shared/Logs/` and
  Desktop MFA in `/var/log/com.okta.deviceaccess/`.
