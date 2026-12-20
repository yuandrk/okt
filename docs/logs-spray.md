# `okt logs spray`

Find client IPs from which sign-ins failed for many **different** usernames:
the signature of password spraying or credential stuffing. Read-only; needs
the `okta.logs.read` scope (already in the default scopes).

```text
okt logs spray [--since 24h] [--min-users 5] [--top 20] [--details] [-o json]
```

- `--since`: whole days (`7d`) or a Go duration (`90m`, `24h`), positive, at most `7d`.
- `--min-users`: report IPs with at least this many distinct failing usernames, 2..1000 (default 5).
- `--top`: at most this many IPs, 1..100 (default 20). `more` is true when other IPs also qualify.
- `--details`: adds the city and country of each IP (personal data).

## How it works

One System Log query with the exact filter
`eventType eq "user.session.start" and outcome.result eq "FAILURE"` (no actor)
over `[now-since, now]`. Events are aggregated per `client.ipAddress` while
they stream in; raw events are not kept. Every event is re-checked (type and
outcome, inside the window, descending order, unique ID) and the query fails
(exit 2) on any malformed response; only a validated paging cursor is followed.

Per IP: distinct attempted usernames (case-insensitive, **count only**),
failures, first and last seen, the top 3 `outcome.reason` values. IPs are
sorted by distinct users, then failures, then IP. Failures without a valid
client IP are not attributed to a fake IP: they are counted in
`unknown_ip_failures`.

## The scan bound

At most 10 pages of 1000 events (10,000 events) are read. If the window holds
more, the scan stops and the result has `"truncated": true`: counts are lower
bounds and IPs may be missing (the newest events are scanned first, so older
ones are the ones left out). This is **not** an error and **not** `LOG_PAGE_LIMIT`; exit
stays 0. Narrow `--since` to scan the whole window.

## Privacy

Attempted usernames of failed sign-ins can contain passwords typed into the
username field. `okt` never prints, stores or returns them: not in text, not
in JSON, not in errors. Only the number of distinct usernames per IP is
reported. Client IPs are shown (that is the point); location only with `--details`.

## Output

```text
Org: https://example.okta.com (profile default)
Failed sign-ins by IP · last 7 days · 7 events scanned · times UTC

  45.150.144.231  2 users  6 failures  Dec 8 12:39 → 12:44 (5 min)  INVALID_CREDENTIALS ×6

1 IP with ≥ 2 distinct usernames.
```

Times are UTC at minute precision (the year appears only if the window spans a
year boundary). A single event shows one time. Under the header, short lines
report failures without a client IP and a reached scan limit. With `--details`
the location follows the reasons (`· Leeds, GB`). When more IPs qualify:
`Showing top N of more; raise --top.` With no findings:
`No IP with ≥ 5 distinct failing usernames.` On a terminal the IP is bold, the
user count red and the time range dim; `--plain`, pipes and `NO_COLOR` print no
escape sequences.

JSON (`result`): `since`, `until`, `scanned_events`, `truncated`, `min_users`,
`ips[]` (`ip`, `users`, `failures`, `first_seen`, `last_seen`, `top_reasons[]`
as `{reason, count}`, and `city`/`country` with `--details`), `more`,
`unknown_ip_failures`. Exit 0 whenever the query completed, findings or not.

## False positives and proxies

The key is `client.ipAddress` only (`request.ipChain` is not used). Behind a
corporate NAT, VPN or cloud proxy many legitimate users share one address and
can look like a spray, and an attacker behind a proxy appears as the proxy
address. An IP at or above the threshold is a lead to investigate, not proof
of an attack. IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) count as the IPv4 address.

## What it does not detect

- Okta ThreatInsight detections (`security.threat.detected` events).
- Attackers rotating IPv6 addresses inside one /64: each address counts separately.
- Distributed sprays from many IPs, each below `--min-users`.
- Failures beyond the scan bound (see `truncated`), failures without a valid IP,
  and other failure kinds (MFA, policy denials).

No finding does not prove there was no attack.
