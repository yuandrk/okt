# `okt event`

`okt event <uuid> [--since 90d] [--details] [-o json]` shows one System Log
event by its UUID, in readable form. Read-only; scope `okta.logs.read`.

`<uuid>` is the canonical 8-4-4-4-12 hex form, any case (normalized to
lowercase). Anything else is `USAGE`, and the value is not echoed.

## How it reads

One request: `GET /api/v1/logs` with `filter=uuid eq "<uuid>"`, `since` =
now - `--since`, `until` = now, `limit` 2 (the bounded log reader with its page
budget; no partial results). `--since` takes whole days (`30d`) or a Go duration
(`720h`); default and maximum `90d` (2160h). This bound is separate from the
7d bound of `logs failures` and `logs changes`. System Log retention is
typically 90 days and may be shorter in your org.

- No event: `NOT_FOUND` (exit 2), "not found within the window (very recent
  events may not be indexed yet; retention may be shorter)", with an
  event-specific hint (no mention of users or logins). It does not prove the
  event never existed; very recent events can take a minute to appear and a
  skewed clock can move the window.
- More than one event for one UUID: `OKTA_API_ERROR` (fail closed).
- A row whose UUID, time or shape does not match the query fails the whole call.

**The `uuid eq` filter is not explicitly confirmed.** Okta documents that the
System Log API accepts SCIM filters on LogEvent properties, but filtering on
`uuid` is not spelled out in its reference. `okt` therefore never trusts the
server filter: every row must carry exactly the requested UUID and a time in
the window. A server that ignores the filter (rows with other UUIDs), rejects it
(HTTP 400) or returns several rows gives `OKTA_API_ERROR` with no output.
Okta's error body is never echoed.

## Fields (`result.event`)

An allowlist; the raw event is never printed.

**Privacy decision.** By default `event` shows the identity of the actor and
targets (id, type, alternate_id such as a login, display_name) and the display
message. This is deliberate: you already hold the event UUID and ask for that
one event. Network and device data (IP, location, user agent, AS/ISP) stays
behind `--details`.

`uuid`, `published` (RFC 3339 UTC), `event_type`, `display_message`,
`severity`, `outcome {result, reason}`, `actor {id, type, alternate_id,
display_name}`, `targets` (same shape, at most 20; `targets_truncated` when
more existed), `transaction_id`, `auth {provider, step}` when present.
Okta-controlled strings are sanitized (control and bidi characters become `?`)
and length-capped. Missing fields are omitted. `result` also has `since` and
`until`, the queried window.

## `--details` (network and device data)

Off by default, like `logs failures --details`: request it only when needed.
Adds `details`: `client_ip`, `city`, `state`, `country`, `user_agent` (raw,
sanitized, capped at 256 runes), `browser`, `os`, `device`, `as_number`,
`as_org`, `isp`, `is_proxy`. No coordinates or postal code.

## Never output

`debugContext.debugData` is not read at all, not even a few well-known keys:
it is free-form and can carry request URIs with tokens, headers and other
secrets, so `okt` leaves it out. Also never read: request and IP chain,
client and session IDs, `detailEntry`/`changeDetails`, transaction detail,
risk and bot data, TLS fingerprint, and any other unlisted field.

## Example

```
$ okt event 5b8a1c2e-0d3f-4a6b-9c7d-1e2f3a4b5c6d
Event 5b8a1c2e-0d3f-4a6b-9c7d-1e2f3a4b5c6d
  Time:          2026-05-01T10:00:00.123Z
  Type:          user.session.start
  Message:       User login to Okta
  Outcome:       FAILURE (INVALID_CREDENTIALS)
  Actor:         Alice A <alice@example.com> [User 00uA...]
```

```json
{"schema_version":"1","command":"event","ok":true,"result":{"since":"...","until":"...","event":{"uuid":"5b8a1c2e-...","published":"...","event_type":"user.session.start","outcome":{"result":"FAILURE"},"actor":{"id":"00u..."},"targets":[]}}}
```

Exit 0 when found, 2 on any error. Works with `OKTA_ORG_URL` and
`OKTA_API_TOKEN`, or a browser session granted `okta.logs.read`.
