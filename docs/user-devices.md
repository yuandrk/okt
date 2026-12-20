# okt user devices

`okt user devices <user> [-o json]` lists the devices Okta reports as enrolled
by one user (`GET /api/v1/users/{userId}/devices`). Read-only; scope
`okta.users.read` per Okta's API reference.

`<user>` is resolved exactly as in `user get`.

## Fields

`id`, `status`, `created`, `last_updated` (device record), `enrolled_at` (when
the user enrolled it), `display_name`, `platform`, `os_version`,
`manufacturer`, `model`, `managed`, `registered`, `secure_hardware_present`,
`disk_encryption_type`. Absent values are omitted. Sorted by display name, then
id.

- `managed` is exactly what Okta sent. Absent or null stays absent in JSON and
  shows as `unknown` in text; it is never defaulted to `false`. It reflects
  Okta's device record, not an independent MDM check.
- `registered` is a plain boolean in the SDK, so an absent value reads `false`.
- Never returned: serial number, IMEI, MEID, UDID, SID, TPM public key hash,
  registration grants (an allowlist wire struct never decodes them).

## Bounds and errors

The endpoint has no `limit`/`after` parameters in SDK v9 and is read once, then
cut at 200 devices (`truncated: true`). If the response carries a `Link`
`rel="next"` header (or one `okt` cannot parse), the list is partial and
`truncated` is also true; the link is never followed because the SDK exposes no
`after`/`limit` for this call.

When the devices endpoint is unavailable for the org or edition (HTTP 404 or 400
on that call, the user having been found) the error code is `OKTA_API_ERROR`
with the message "devices endpoint unavailable for this org or edition, or the user
was removed" (the Okta error code is kept). `NOT_FOUND` is not used
there: it would wrongly say the user does not exist. No new error code was added.

## Example

```json
{"schema_version":"1","command":"user devices","ok":true,"result":{
 "user_id":"00u1abcd2EFGH3ij4k5L","login":"alice@example.com","truncated":false,
 "devices":[
  {"id":"guo1","status":"ACTIVE","created":"2025-01-02T03:04:05Z","last_updated":"2025-02-03T04:05:06Z","enrolled_at":"2025-01-02T03:05:00Z","display_name":"Alice MacBook","platform":"MACOS","os_version":"14.2","manufacturer":"Apple","model":"MacBookPro","managed":true,"registered":true,"secure_hardware_present":true,"disk_encryption_type":"ALL_INTERNAL_VOLUMES"}
 ]}}
```

Exit codes: 0 on success (also with no devices), 2 on any error.
