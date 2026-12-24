# okt user factors

`okt user factors <user> [-o json]` lists the MFA factors Okta's Factors API
reports for one user. Read-only; scope `okta.users.read`.

`<user>` is resolved exactly as in `user get` (ID, login or login shortname;
blank or malformed is `USAGE` before any call; unknown is `NOT_FOUND`).

## Fields

`id`, `type` (factorType), `provider`, `status`, `vendor_name`, `created`,
`last_updated` (RFC 3339 UTC) and, from the factor profile only, `platform`,
`device_type`, `version`, `device_name`. Fields Okta does not report are
omitted. Sorted by type, then id. At most 200 factors; `truncated` says more
existed. Okta-controlled strings are sanitized and capped.

Never returned: phone numbers, email addresses, credential IDs, keys, `_embedded`
and every other profile key (an allowlist wire struct never decodes them).

## FastPass

`"fastpass": true` is set when `type` is `signed_nonce`. Okta's
[Factors API reference](https://developer.okta.com/docs/api/openapi/okta-management/management/tag/UserFactor/)
lists it as Okta FastPass (Identity Engine). To see whether FastPass is used and
works, run [`okt user fastpass`](user-fastpass.md). Absence does not prove FastPass is not enrolled (classic orgs
never show it). The Factors API is also not the full authenticator picture;
treat the list as "what the Factors API reports".

`access check` uses the separate, narrower `ListFactors`.

## Example

```json
{"schema_version":"1","command":"user factors","ok":true,"result":{
 "user_id":"00u1abcd2EFGH3ij4k5L","login":"alice@example.com","truncated":false,
 "factors":[
  {"id":"ufs1","type":"push","provider":"OKTA","status":"ACTIVE","vendor_name":"OKTA","created":"2025-01-02T03:04:05Z","last_updated":"2025-02-03T04:05:06Z","platform":"IOS","device_type":"SmartPhone_IPhone","version":"17.2","device_name":"Alice iPhone"},
  {"id":"ufs2","type":"signed_nonce","provider":"OKTA","status":"ACTIVE","fastpass":true}
 ]}}
```

Exit codes: 0 on success (also with no factors), 2 on any error.
