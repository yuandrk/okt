# `okt app get`

Read-only. Shows an app's configuration as Okta reports it, without secrets and without assignments.
Credentials: the SSWS token from the environment (`OKTA_ORG_URL`, `OKTA_API_TOKEN`) when either variable is set; otherwise the browser session from `okt init`/`login`, which must have been granted `okta.apps.read`. A missing scope is `INSUFFICIENT_SCOPE` (exit 2, no request sent); see [browser-login.md](browser-login.md).

Shortcut: `okt app <id|label>` runs `app get` and accepts the same flags. A subcommand name always wins (`get`, `link`, `members`); use `okt app get <label>` for an app with such a label. The JSON `command` is still `app get`.

```sh
okt app get <app-id|label> -o json
```

`<app>` is a `0oa...` ID or the app label (case-insensitive exact match). Several matches, or only prefix
matches, are `AMBIGUOUS`; no match is `NOT_FOUND`; a blank ref is `USAGE` (before any Okta call). Exit 0 on success, 2 on tool errors; never 1.

With a 20-character app ID, one `GET /api/v1/apps/{id}` supplies the
configuration and identity. A label requires a list lookup first. These
counts exclude any SDK retries.

## Result (JSON)

`result.app` always has `id`, `label`, `name`, `status`. Everything else is omitted when Okta does not report it; nothing is fabricated.

```json
{"app": {
  "id": "0oa1abcd2EFGH3ij4k56", "label": "Example Web", "name": "oidc_client", "status": "ACTIVE",
  "sign_on_mode": "OPENID_CONNECT",
  "created": "2025-01-02T03:04:05Z", "last_updated": "2025-02-03T04:05:06Z",
  "client_id": "0oa1abcd2EFGH3ij4k56", "token_endpoint_auth_method": "client_secret_basic",
  "application_type": "web", "grant_types": ["authorization_code"], "response_types": ["code"],
  "redirect_uris": ["https://app.example.com/callback"],
  "post_logout_redirect_uris": ["https://app.example.com/"],
  "initiate_login_uri": "https://app.example.com/login",
  "access_policy_id": "rst1abcd2EFGH3ij4k56"
}}
```

SAML apps report `sso_acs_url`, `audience`, `recipient`, `destination` and `subject_name_id_format` instead of the OIDC fields. `access_policy_id` is the last path segment of the app's `accessPolicy` link, only when it looks like an Okta ID. Dates are RFC 3339 UTC.

- **No secrets by construction.** The response is decoded through an allowlist; `client_secret`, signing keys and certificates, `credentials.signing`, scheme passwords and `settings.app` values are never decoded, so they cannot appear in text or JSON.
- Lists keep Okta's order and are capped at 50 entries (`lists_truncated` names a capped list); strings are capped at 300 characters. Control and bidi characters in Okta-controlled text become `?`.
- Assigned users and groups are not fetched: use `okt app members <app>`. Text output ends with that hint.
- It shows configuration. Use [`okt access check <user> <app>`](why.md) to check for sign-in blockers.
