# API data-accuracy and rate-limit audit

Scope: every leaf command in `okt describe` (SDK `okta-sdk-golang/v9 v9.0.0`), as a static
code audit. Companions: [api-measurements.md](api-measurements.md) (synthetic request counts) and
[rate-limit-audit.md](rate-limit-audit.md) (SDK retry and timeout behaviour, findings F1–F7). No
live tenant was used for any of the three documents.

**Findings 1–2 fixed:** the adapter now distinguishes caller cancellation from a final 429.
For current CI guidance see [section 7](#7-403--429--timeout-semantics).

## How to read this

- **Fact**: read from this repo or the pinned SDK source (file/symbol cited), or pinned by a test in the
  companion documents (cited as "observed").
- **Estimate**: arithmetic assuming full intermediate pages, unless noted. Short or empty pages
  with continuation links can **increase** the number of requests needed to read the same items.
- **Unverified**: depends on the tenant, edition, engine (Classic vs Identity Engine) or Okta behaviour that
  this repo does not prove. Official references are in [References](#references); they were not validated live.
- `P(n) = max(1, ceil(n / 200))`: native requests to read `n` items at page size 200 (`pageSize`,
  `internal/okta/sdk.go`). "Request" means one HTTP request before any retry.

## 1. Client behaviour that applies to every command

| Topic | Behaviour | Source |
|---|---|---|
| Auth | SSWS `Authorization: SSWS <token>` (env mode) or `Bearer` access token (browser session). No refresh token is stored, so an expired session is `LOGIN_REQUIRED`. | `buildSDKConfigMode`; `internal/auth/login.go` |
| Retry on 429 | Reactive only. `MaxRetries` defaults to 2 (cap 10): at most `MaxRetries + 1` = **3 requests** per logical call (observed). Wait = `X-Rate-Limit-Reset - Date + 1` s, capped at 30 s, no jitter. | `defaultMaxRetries`; rate-limit-audit "Observed behavior" |
| Other errors | 5xx, 401, 403 and client timeouts are not retried in the fixtures. The SDK retries `io.EOF` without incrementing the 429 counter. | rate-limit-audit F6 |
| 429 with missing or malformed `Date` / `X-Rate-Limit-Reset` | 1 request, no retry. The adapter recovers `RATE_LIMITED` from the transport status (F1). | `TestAuditMissingOrMalformedResetHeaders`, `TestMalformedResetStillReportsRateLimited` |
| Call deadline | After attempts at 0 and 25 s, the SDK deadline interrupts the second wait at 30 s (virtual time). The caller context remains active and the last attempt returned 429, so the adapter reports `ErrRateLimited` (F7). | `TestAuditSDKInternalTimeoutDuringSecondWait` |
| Cancel/deadline classification | Caller cancellation or deadline maps to `CANCELLED` both in flight and during SDK backoff, taking precedence over a previous 429 (F2). | `callTrace.callerErr` |
| Transport | HTTP client timeout 2 min per attempt, TLS 1.2+, no proxy, redirects never followed (a 3xx becomes an API error). | `newDefaultHTTPClient` |
| Proactive throttling | Off (`RateLimit.Enable=false`): oktool never reads `X-Rate-Limit-Remaining` to slow down (observed). Cache is off. | `buildSDKConfigMode` |
| Concurrency | One `okt` process issues requests sequentially. Several processes or jobs sharing a token or org do run concurrently and count together against Okta limits (see below). | all `cmd/oktool/*.go` |
| Error mapping | 404 `NOT_FOUND`, 401 `UNAUTHORIZED`, 403 `FORBIDDEN`, 429 `RATE_LIMITED`, everything else including malformed responses `OKTA_API_ERROR`. | `kindForStatus`; `classify` |
| Exit codes | 0 OK, 1 finding, 2 tool error. **Most** API errors exit 2, but not all: `doctor` reports a 403, 429 or network failure as a failed check (exit 1); `whoami` reports an identity failure inside a successful result; `logs failures --follow` prints `RATE_LIMITED` polls and continues (exit 0 if it finishes). | `cmd/oktool/main.go`, `doctor.go`, `whoami.go`, `logs_follow.go` |
| Pagination parser | Strict `Link` parser: unknown shapes, several `next`, missing or duplicate `after`, repeated cursor, or over 1000 pages fail with `OKTA_API_ERROR` and no partial result. | `paginate`, `nextCursor`, `parseLinkHeader` |
| Rate-limit values | Okta applies several **overlapping** buckets (org-wide, per endpoint group, per client or token, concurrent-request limits) whose values depend on plan and token type. This repo contains no numbers and none are claimed. Do not assume one bucket per command or per token. See [Okta rate limits](https://developer.okta.com/docs/reference/rate-limits/) and [Monitor rate limits](https://developer.okta.com/docs/reference/rl2-monitor/). | n/a |

**Retry multiplier for 429 alone** (not for EOF; see F6). With short advertised resets the worst case is `3 x` the baseline request count of a
command; with a long reset the 30 s deadline usually ends the call first. Use `3 x` only as a loose upper
bound. SDK retries are per request. `--max-wait` caps scheduled retry delays across calls (F5).
`--api-stats` reports how many 429 responses occurred, not how much time they cost (F4).

## 2. Endpoint map

Resolved from the pinned SDK (`localVarPath` in `okta-sdk-golang/v9@v9.0.0/okta/api_*.go`). All are `GET`
except the policy simulation and the OAuth token exchange.

| Reader method (`internal/okta`) | HTTP | Path and key query |
|---|---|---|
| `GetUser` | GET | `/api/v1/users/{idOrLoginOrMe}` |
| `ListUsersByStatusPage` | GET | `/api/v1/users?filter=status eq "S"&limit<=200&after=` |
| `ListUserGroups`, `ListUserGroupsPage` | GET | `/api/v1/users/{id}/groups?limit<=200&after=` |
| `ListFactors`, `ListFactorDetails` | GET | `/api/v1/users/{id}/factors` (no pagination in code) |
| `ListUserDevices` | GET | `/api/v1/users/{id}/devices` (one request; a `next` link only sets `truncated`) |
| `GetApp`, `GetAppConfig`, `GetAppLinks` | GET | `/api/v1/apps/{id}` (one endpoint, three views) |
| `ListApps`, `ListAppsPage` | GET | `/api/v1/apps?q=&filter=status eq "S"&limit<=200&after=` |
| `GetAppAssignment` | GET | `/api/v1/apps/{appId}/users/{userId}` |
| `ListAppGroups` | GET | `/api/v1/apps/{appId}/groups?limit=200&after=` |
| `ListAppUsers` | GET | `/api/v1/apps/{appId}/users?expand=user&limit<=200&after=` |
| `ListAppGroupAssignments` | GET | `/api/v1/apps/{appId}/groups?expand=group&limit<=200&after=` |
| `ListDeviceAccounts` | GET | `/api/v1/devices/{id}/os-accounts?expand=users,account_linked_enrollments` (one request per computer; sent through the SDK's `ListDeviceUsers`, whose route the transport replaces, because SDK v9.0.0 has no method for it) |
| `GetGroup` | GET | `/api/v1/groups/{id}` |
| `ListGroupsByName` | GET | `/api/v1/groups?q=&limit=200` (one page) |
| `GetGroupMemberTotal` | GET | `/api/v1/groups?filter=id eq "G"&expand=stats&limit=2` |
| `GetGroupMemberMatch` | GET | `/api/v1/groups/{id}/users?search=<field> eq "x"&limit=2` (field `profile.login` or `id`) |
| `ListGroupMembers`, `ListGroupMembersPage` | GET | `/api/v1/groups/{id}/users?limit<=200&after=` |
| `ListAdmins` | GET | `/api/v1/iam/assignees/users?limit<=200&after=`, then per user `/api/v1/users/{id}/roles` and `/api/v1/users/{id}` |
| System Log readers: `ListSessionStartFailures`, `ListUserChanges`, `ListDeviceAccessEvents`, `ListGroupMembershipEvents`, `ListSignInFailuresByIP`, `ScanAppSSO`, `GetLogEvent` | GET | `/api/v1/logs?filter=&since=` on the first page, `after=` on later pages, plus `until=&sortOrder=DESCENDING&limit=` (page size per section 4) |
| `GetGroupRule` | GET | `/api/v1/groups/rules/{ruleId}` |
| `GetPolicySimulation` (`access check --policies`) | **POST** | `/api/v1/policies/simulate?expand=EVALUATED`, read-only evaluation, one request object |
| `ProbeRead` (`doctor`) | GET | `/api/v1/users`, `/groups`, `/apps`, `/logs?since=now-5m`, `/iam/assignees/users`, each `limit=1` |
| `init`, `login` | browser, then POST | `/oauth2/v1/authorize` (browser), `/oauth2/v1/token` (code exchange, 30 s client timeout) |

Unverified: that `/iam/assignees/users` plus `/users/{id}/roles` return the same assignment set (direct and
group-derived) as the Admin Console; code only checks `assignmentType` is `USER` or `GROUP`.

## 3. Per-command audit (non-log)

Baseline = requests before retries. Page-count formulas are estimates, not request budgets. Measured counts for
small fixtures are in [api-measurements.md](api-measurements.md).

- `R_app`, app reference: an ID (`0oa` + 17 characters) costs 1 (`GET /apps/{id}`). Estimate for a label:
  `P(matches)` on `GET /apps?q=<text>` (`q` is a prefix match on label or name; a short prefix can match many
  apps). Only an exact, case-insensitive label resolves; prefix-only matches give `AMBIGUOUS`.
- `R_grp`, group reference: an ID (`00g` + 17 characters) costs 1. A name costs 1 (`GET /groups?q=`, limit
  200) and **fails closed** (`OKTA_API_ERROR`, "supply the group ID") if Okta returns a `next` link or 200 or
  more results.

| Command | Baseline requests | Pagination, caps | Partial, empty, permission semantics |
|---|---|---|---|
| `user get` | 3: `GetUser`, one groups page (`--limit` 1..200, default 20), `ListFactors`. | One groups page, `next_cursor` to resume; `groups_total` only on a complete, non-resumed read. | A failure on any step aborts without partial output. Truncation is explicit (`groups_truncated`). `ListFactors` has no output cap here. |
| `user factors` | 2: `GetUser`, `ListFactors`. | Output capped at 200 (`maxFactorDetails`) with `truncated`. | **An empty list is not proof the user has no MFA**: it is only what the caller's read returned for supported factor types (unverified). Do not use it as an MFA-gap verdict. |
| `user devices` | 2: `GetUser`, `/devices`. | One request; capped at 200 (`MaxUserDevices`); a `next` link sets `truncated`. | 400 or 404 from `/devices` is re-labelled `OKTA_API_ERROR` with an "unavailable for this org or edition, or the user was removed" note, so the two causes cannot be told apart. |
| `user psso` | 2 + one per macOS or Windows device, at most 12. | At most 10 computers (`maxPSSODevices`); more set `truncated`. | Early Access endpoint: 400 or 404 is `OKTA_API_ERROR`. Needs the optional scope `okta.devices.read`. |
| `user diff` | `2 + P(Ga) + P(Gb)` (`Ga`, `Gb` = the two users' group counts). | Full pagination, fails closed. | Compares visible group sets by ID. |
| `user peers` | at most 22: `GetUser`, one groups page (at most 20 groups), one members page (200) per scanned group (at most 20; the group named exactly `Everyone` is skipped). | Fixed bounds. | `source_incomplete` when any cursor is advertised; counts are then lower bounds. Exit 0 either way. A fan-out command like `admins`, with a smaller ceiling. |
| `user timeline` | `1 + L + F`, with `L` and `F` each 1..10 log requests (section 4). | `--limit` and `--since` (7 d max) bound each source. | One failed source aborts, no partial merge. |
| `user fastpass` | 4..13: `GetUser`, `ListFactorDetails`, `ListUserDevices`, then 1..10 log pages. | Factors, devices and the newest 100 MFA events, each with its own truncation flag. | A failed read aborts. |
| `user troubleshoot` | 3..12: `GetUser`, `ListFactorDetails`, then 1..10 log pages. | Up to 200 factors and `--limit` recent failure or denial events. | A failed read aborts. Counts describe the returned sample, not an MFA or access verdict. |
| `user access` | 2 for user and app page; if `g` apps have `GROUP` scope, add one shared membership page and `g` app-group pages. | 1..20 apps; each group list capped at 200. | A matching group is evidence, not proof of the original assignment source or effective access. |
| `user search` | 1 `GET /users` with a single `search` expression. | One page (default 20, max 200); `next_cursor`. | Eventually consistent. A substring match does not establish identity. |
| `group apps` | `R_grp + 1` for `GET /groups/{id}/apps`; no per-app reads. | One page (default 20, max 200); `next_cursor`. | Group assignments visible to the caller, not access for individual members. |
| `group empty` | 1 `GET /groups?expand=stats`; no member reads. | One page of groups (default 50, max 200), even when none match. | Only explicit zero counts qualify. Missing counts are unknown; zero does not mean unused. |
| `app orphaned` | 1 app list + one user read per app + one group read per app with no reported users. | Scan 1–10 apps, default 5. An empty assignment page with a next link aborts the report. | Both lists must be empty. No visible assignments does not establish disuse. |
| `users --status S` | 1 (`limit` 1..200). | One page; `next_cursor`. | The status filter is eventually consistent (code comment in `ListUsersByStatusPage`): a user whose status just changed can be missing or stale. Lag size unverified. |
| `users stale` | 1 `GET /users` filtered to `ACTIVE`, then local date comparison. | `--limit` bounds rows scanned, not matches. Check `truncated` even with no matches. | Same status lag. Unknown last login is counted separately, not evidence of inactivity. |
| `users no-mfa` | 1 `GET /users` plus 1 factor read per returned `ACTIVE` user. | One source page, default 10, max 20. Any failed factor read aborts the page. | [Enrollment policy and client context](users-no-mfa.md) limit visibility. No reported active factor is not proof of absent MFA. |
| `audit` | Same as `users no-mfa`: reuse the user page for local login comparisons. | One page, default 10, max 20. No partial report on error. | [Two overlapping lists](audit.md), not a tenant-wide verdict. Unknown login dates do not prevent factor checks. |
| `apps` | 1 (`limit` 1..200). | One page; `next_cursor`. | Sorted by label within the page only. |
| `app get`, `app link` | ID: one `GET /apps/{id}`. Label: `R_app + 1`. | None. | Output allowlisted: lists capped at 50, links at 20. |
| `app members` | `R_app + U + G`. `U` and `G` are each at most `floor(limit / min(limit,200))` native requests (5 for `--limit 1000`), fewer when Okta has no more data. | Whole native requests only: `--limit 250` returns at most 200 per list. Groups use `max(20, limit)` (native minimum 20). | `--scope` filters **after** the source page is read, so an empty page does not mean none assigned (`filter_note`); `next_cursor` can accompany a short or empty page. |
| `app unused` | `R_app + A + S`. `A` at most 20 (4 calls to `ListAppUsers` × 5 native pages, including short pages); `S` at most 50 log pages. | Assignments hard cap 2000 (`APP_TOO_LARGE`). SSO scan cap 50 pages x 1000 events, window 1..90 d. | Browser mode checks both scopes before any request. A 403 on the log scan can come after assignments were read; the result is discarded. Check `scan_complete` and `effective_since`. Zero assignees skips the scan. |
| `group members` | Page mode: `R_grp + 1 (stats) + M`, `M` at most `floor(limit / min(limit,200))` (5 for `--limit 1000`); default `--limit 20` with an ID: 3. `--user`: `R_grp + 1`. | Whole native requests only (as above). | Stats count can be `null`. `--user` search is eventually consistent: **`not_reported` is not proof of absence**; unsupported on `APP_GROUP`. Sorted within the page only. |
| `group members --snapshot` | `R_grp + P(N)` for full pages, plus possible lookahead at the cap. Short pages can cost more (`maxPages` = 1000). | Cap 10000 (`GROUP_TOO_LARGE`). | All or nothing: any error exits 2 with empty stdout. Members added or removed during the sequential read can be missed; duplicates abort. |
| `group diff` | Two distinct groups: `2 × R_grp + P(A) + P(B)` for full pages, plus possible lookahead. Identical refs share a lookup; each distinct group ID is scanned once. | Up to 10000 members per group. Short pages can cost more. | No partial comparison. Compares visible user IDs, not logins or effective access. Reads are not atomic. |
| `group source` | at most 18: `GetUser`, `R_grp`, at most 5 user-group pages, at most 10 log pages (100 events each), plus 1 `GetGroupRule` only when a rule event is latest. | Window 1..90 d; at most 1000 events scanned; membership scan stops after 1000 groups. | Unconfirmed membership or `exhausted=false` yields an ambiguous or unknown source, not a claim. The rule lookup is the rule's current state, not necessarily the one that fired. Log retention is org-dependent (unverified). |
| `admins` | `A + 2 × n`: `A` actual assignee pages including lookahead, two reads per retained admin (`/roles`, `/users/{id}`). With full pages: 101 for 50 admins, 401–402 for 200. Measured: 51 for 25. | `--limit` 1..200. Short pages can raise `A` up to `maxPages`. | Sequential; one failure after retries discards all work. A user removed between list and detail gives `OKTA_API_ERROR`. |
| `access check` (legacy `why`) | 6 for IDs and small lists (measured: 6): `GetUser`, `R_app`, assignment, `P(Gu)` user-group pages, `P(Ga)` app-group pages, `ListFactors`. Grows with group counts. `--policies` adds 1 POST. | Group lists are fully paginated; fails closed. | A 404 on the assignment lookup means "not assigned" (an input to the verdict); every other error aborts. Simulation sends the app and user IDs, not the group lists. |
| `open user`, `open app`, `open group` | 1 lookup (`GetUser`, `R_app`, or `R_grp`). | None. | Builds a console URL only; the admin host comes from the org URL. |
| `whoami` | SSWS: 1 (`/users/me`). Browser: 1, skipped without `okta.users.read`. | None. | Best effort: an identity failure is part of a successful result. |
| `doctor` | at most 5, sequential, `limit=1`, 15 s per probe. | None. | Browser mode skips areas whose scope is missing. A 2xx whose item cannot be decoded counts as OK. A 403, 429 or network failure is a failed check, exit 1. |
| `config`, `describe` | 0 Okta requests, no local writes. | n/a | n/a |
| `update` | 0 Okta requests. Explicit GitHub release lookup via `gh`. | No release assets downloaded. | Okta request budgets and statistics do not cover GitHub. |
| `mac status` | 0 Okta requests, no network, no local writes. | Four fixed macOS tools, 10 s each. | macOS only, elsewhere `USAGE`. Needs no credentials. |
| `logout` | 0 Okta requests. **Writes local state**: deletes the saved session from the OS secure store. | n/a | `writes_local_state` in `describe`. |
| `init`, `login` | Browser authorize plus one `/oauth2/v1/token` POST; no Management API request. | n/a | Write local profile and secure store; interactive; exit 2 `INTERACTIVE_REQUIRED` without a terminal. |

### Auth modes

- **`ssws_env`**: the token has its owner's permissions; 403 depends on the owner's admin role.
- **`browser_session`**: OAuth scopes are a ceiling; the admin also needs matching Okta permissions.
  `INSUFFICIENT_SCOPE` (before any request) and `FORBIDDEN` (Okta refused) are different failures.
  `access check --policies` also needs the optional `okta.policies.read`.

## 4. System Log commands

Shared mechanics (`fetchLogEvents`, `internal/okta/logs.go`): the first page uses `since` and `until`, later
pages use `after` plus the same `until`, filter and order; the page size shrinks to what is still missing; a
lookahead of 1 sets `truncated`; at most 10 pages (`maxLogPages`), then `LOG_PAGE_LIMIT` with no results.
Every event is re-validated (type, outcome, window, order, duplicate UUID) and a mismatch aborts.

| Command | Requests (upper bound unless noted) | Window, caps |
|---|---|---|
| `logs failures --user` or `--app` | 1..10, usually 1 (limit 1..100 plus lookahead). No `GetUser`: the supplied login or ID goes straight into the filter, so a login that does not exist returns an empty result (not `NOT_FOUND`) and events recorded under an older login are not matched. | `--since` at most 7 d (`MaxLogWindow`). `--outcome`, `--with-success`, `--details` change the filter, not the request count. |
| `logs failures --follow` | One query (limit 100, 1..10 requests) per poll every 15 s for `--for` up to 2 h: about 480 polls at most (2 h / 15 s). | Poll windows overlap by 2 min, lookback capped at 10 min, dedupe of 5000 entries. On `RATE_LIMITED` the interval doubles up to 2 min and the missed window is re-read; other errors stop it. Long-running; not for CI. |
| `logs changes` | `GetUser` + 1..10. | `--limit` 1..100, `--since` up to 7 d, allowlisted change types, `SUCCESS` only. |
| `logs device-access` | `GetUser` + 1..10. | `--limit` 1..100, `--since` up to 7 d, allowlisted device, MFA and device session types. |
| `logs spray` | 1..10 pages of 1000 events (`SprayMaxPages`). | `truncated=true` when the 10th page still has `next`: only the newest 10000 failures were aggregated and per-IP counts are lower bounds. `--min-users` 2..1000, `--top` 1..100. |
| `event <uuid>` | 1..10, usually 1. | Window up to 90 d. `NOT_FOUND` notes that very recent events may not be indexed and retention may be shorter. |
| `app unused` scan | up to 50 pages of 1000. | 1..90 d. |
| `group source` events | up to 10 pages of 100. | 1..90 d. |
| `user timeline` | two independent log queries, each 1..10. | 7 d window, limit applied per source. |
| `user fastpass` | one MFA query, 1..10 log requests after the user, factors and devices. | Up to 7 d (default), newest 100 MFA events. |
| `user troubleshoot` | one failure query, 1..10 log requests after the user and factors. | Up to 7 d, 1..100 events across failures and denials combined. |
| `doctor` log probe | 1, `limit=1`, last 5 min. | n/a |

Log-specific accuracy points:

- The System Log is an event feed. `--follow` compensates for ingestion delay with a 2-minute overlap; one-shot
  commands do not, so events from the last minutes can be missing. Actual delay and retention are unverified.
- Log errors use `callTrace.logsErr`: for HTTP responses the status alone picks the category and Okta's `errorCode` is **not**
  copied, unlike non-log calls (`wrapErr` copies a safe `E0000xxx`).
- App-scoped denial event types (`application.policy.sign_on.deny_access`,
  `app.generic.unauth_app_access_attempt`) have no documented outcome values, so they are filtered by event
  type only and the outcome is reported as received.

## 5. CI suitability

| Rating | Commands | Reason |
|---|---|---|
| Small with ID lookups | `users`, `users stale`, `user search`, `apps`, `group apps`, `group empty`, `app get`, `app link`, `user factors`, `user devices`, `whoami`, `doctor`, `open` with `--print` | Up to 5 requests with IDs. App labels can require pagination. |
| Small for small tenants, grows with data | `user get`, `access check` (including `--policies`), `user diff`, `app members`, `group members` (page mode) | Paginated or list-dependent: cost rises with group counts, list sizes and `--limit`. Completeness depends on truncation flags (section 6). |
| Bounded fan-out | `group members --snapshot`, `group diff`, `app orphaned`, `users no-mfa` and `audit` (up to 21 each), `user peers` (up to 22), `user access` (up to 23), `group source` (up to 18), `logs failures`, `logs changes`, `user timeline` (up to 21), `user troubleshoot` (up to 12), `user fastpass` (up to 13), `event` | Cost depends on tenant size. Stagger jobs and bound retries. |
| Heavy | `app unused`, `logs spray` (up to 10 x 1000 events), `admins` | Run on a schedule, not on every change. |
| Not for CI | `logs failures --follow`, `init`, `login` | Long-running or interactive (`init`/`login` exit 2 `INTERACTIVE_REQUIRED` without a terminal). |
| No Okta traffic | `describe`, `config`, `mac status`, `update` (GitHub only); `logout` (**writes local state**) | `logout` deletes the saved session, so avoid it on a shared CI runner profile. |

Concurrency: Okta limits are overlapping buckets and include concurrent-request limits (see section 1), so
parallel jobs on one org can hit limits that a single sequential `okt` never would. Stagger heavy commands.

## 6. L1 accuracy traps

1. **`access check`: `NO_BLOCKERS_FOUND` is not "can sign in".** Sign-on policy, network zones, device and risk rules are not read
   (`why.Evaluate`). `--policies` adds evidence only and never changes the verdict.
2. **`NO_MFA_FACTOR` is a warning, not a block**, and an empty factor list (`user factors`, `user get`) is not
   proof the user has no MFA. Only `ACTIVE` factors are counted.
3. **Assignment scope is Okta's single answer.** `GetApplicationUser` returns one `scope`; a user assigned
   directly and by group gets whichever Okta returns. Group attribution intersects the user's groups with the
   app's groups; an empty intersection gives `GROUP_ATTRIBUTION_UNRESOLVED`, not an invented group.
4. **Group membership comes from `/users/{id}/groups`** as Okta reports it. Eventual consistency after a rule
   or membership change is unverified.
5. **`not_reported` (`group members --user`) is not a denial.**
6. **Truncation flags are the only completeness signal**: `*_truncated`, `truncated`, `source_incomplete`,
   `scan_complete`, `exhausted`, `more`, `next_cursor`. `next_cursor` can appear on an empty page.
7. **`--limit` is a ceiling, not a count** for `app members` and `group members` above 200.
8. **Ordering is per page** for members, users, apps and groups.
9. **`app unused` with `scan_complete=false`**: a user absent from the scanned part is shown without a sign-in;
   `effective_since` says how far back the scan reached. Retention may be shorter than `--days` (unverified).
10. **`logs spray` counts are lower bounds when truncated**, and IPs are grouped as reported (shared egress
    addresses inflate or hide a spray).
11. **Dates.** An empty `last_login` means never or not recorded, never a fabricated date.
12. **Exit 1 means a finding; exit 2 means the answer is unknown**, with the exceptions in section 1 (`doctor`,
    `whoami`, `--follow`). Treat 403, 429 and timeouts as "unknown", never as clean.
13. **Caller cancellation and deadline share `CANCELLED`.** This includes interruptions
    during SDK backoff (F2). Do not assume the caller wants a retry.
14. **Name resolution needs an exact match**; prefix-only gives `AMBIGUOUS`, and a group name that matches 200
    or more groups cannot be resolved by name.
15. **`logs failures --user`** does not verify the user exists and does not match events under a former login.

## 7. 403 / 429 / timeout semantics

| Condition | Behaviour | Exceptions |
|---|---|---|
| 401 | `UNAUTHORIZED`, exit 2, not retried. Browser mode: `okt login`. | `doctor` marks the credential rejected and skips the remaining probes. |
| 403 | `FORBIDDEN`, exit 2, not retried, no partial output. | `doctor` reports a failed check (exit 1). Browser mode raises `INSUFFICIENT_SCOPE` before any request when a required scope is absent (including `okta.logs.read` for `app unused`); SSWS mode has no such check. `access check --policies` maps 400, 403, 404, 405 and 501 to one hint that does not name a cause. |
| Local request budget | `REQUEST_BUDGET_EXCEEDED`, exit 2, if the next attempt would exceed `--max-requests`. No request is sent for that attempt. | This is not HTTP 429. It stops even `logs failures --follow`; earlier output remains visible. |
| Local wait budget | `WAIT_BUDGET_EXCEEDED`, exit 2, if the next retry delay would exceed the remaining `--max-wait` budget. | Not an elapsed-time limit. Incompatible with `logs failures --follow`. |
| 404 | `NOT_FOUND` for reads by ID. | `access check` treats 404 on the assignment lookup as "not assigned". `user devices` turns 400 or 404 into `OKTA_API_ERROR`. `admins` turns a vanished assignee into `OKTA_API_ERROR`. `group source` turns a 404 on the rule lookup into a "not found" rule state. |
| 429 | For 429s alone, up to 3 attempts by default (not a bound on `io.EOF`, F6). A final 429 normally yields `RATE_LIMITED`, exit 2, even with unusable reset headers (F1) or an SDK deadline during backoff (F7). | Caller cancellation or deadline takes precedence (F2). `logs failures --follow` backs off on `RATE_LIMITED` up to 2 min and continues. See section 1 for `doctor` and `whoami`. |
| Timeout or cancellation | Caller cancellation or deadline yields `CANCELLED` in flight or during backoff. An SDK deadline reported as `context.DeadlineExceeded` in flight also maps to `CANCELLED`. Limits: 30 s per SDK call, 2 min per HTTP attempt, 15 s per `doctor` probe. | For an SDK deadline during a 429 wait, see F7 above. A `doctor` probe timeout is a failed check. |
| 5xx, network | `OKTA_API_ERROR`, not retried by the SDK (`io.EOF` excepted). | n/a |

**Retrying jobs.** Retrying a command restarts paging unless a supported `--after` cursor is supplied.
Bound retries and delay them on `RATE_LIMITED`. Do not automatically retry `CANCELLED`: it can mean Ctrl+C.
`OKTA_API_ERROR` is a mix: transient causes (5xx, network failures)
and non-transient ones (malformed or duplicate pages, repeated cursors, `user devices` 400/404, a vanished
assignee, an over-large group name lookup). Do not retry it blindly or branch on human-readable messages.

## 8. Prioritized findings and optimizations

F1–F7 refer to the [SDK audit](rate-limit-audit.md), which distinguishes local tests from source analysis.

| # | Priority | Finding | Where | Suggested action |
|---|---|---|---|---|
| 1 | High | **Fixed (F2/F7):** caller interruption during backoff yields `CANCELLED`; an SDK-only timeout while waiting after 429 yields `RATE_LIMITED`. | `callTrace.callerErr`, `callTrace.lostRateLimit` | Keep caller and SDK deadline tests separate. |
| 2 | High | **Fixed (F1):** a final 429 with unusable reset headers still yields `RATE_LIMITED`. | `traceTransport`, `TestAuditMissingOrMalformedResetHeaders` | Verify the final attempt's status on SDK upgrades. |
| 3 | High | `admins` costs `2n` plus pages, sequential, no resume, all-or-nothing; other commands fan out too (`user peers`, `group source`, `app unused`). | `ListAdmins`, `findPeers`, `collectGroupSource` | Use `--max-requests` to cap attempts. Document request cost in `describe` and measure latency. |
| 4 | Medium | **Partial (F4):** `--api-stats` reports attempts, 429 responses, transport failures and the last observation. `--max-wait` limits scheduled delays (F5), not actual elapsed time. | [Retry wait budget](automation.md#retry-wait-budget) | Do not infer SDK sleep time from gaps between attempts or global quota from one response. |
| 5 | Medium | **Fixed:** `app get` and `app link` use one detail read per direct ID before retries. | `app_get.go`, `app_link.go` | [Before and after](api-measurements.md#direct-app-reads-before-and-after). |
| 6 | Medium | `--limit` above 200 not divisible by 200 returns fewer rows than asked. | `appListPage`, `readGroupMembers` | Report an effective limit in the result. |
| 7 | Medium | `group members` page mode spends one stats request per page, including resumed pages. | `GetGroupMemberTotal` | Skip stats on resumed pages or carry the total in the cursor. |
| 8 | Medium | `logs spray` and `app unused` flag truncation only in output; a CI parser can ignore it. | `SprayMaxPages`, `MaxAppSSOPages` | Offer an opt-in fail-if-truncated exit, or document that flags must be checked. |
| 9 | Medium | Group-by-name resolution fails above 200 matches; app-by-label can page the whole prefix result. | `ListGroupsByName`, `ListApps` | Prefer IDs in CI; document the cost. |
| 10 | Low | System Log errors deliberately omit Okta's `errorCode`; other calls can keep a validated code. | `callTrace.logsErr` | Keep the privacy boundary; use stable CLI codes for automation. |
| 11 | Low | `user get` has no cap on the factor list (`user factors` caps at 200). | `ListFactors` | Apply the same bound. |
| 12 | Low | Per-page sorting only. | `toGroups`, `ListAppsPage` | State it in `describe`. |
| 13 | Low | F3: retry marker headers accumulate on each retry. | SDK `doWithRetries` | None needed; note for upgrades. |
| 14 | High | F6: seven synthetic `io.EOF` errors then success took eight attempts. Even `NoRetries` did not stop EOF retries. | SDK `doWithRetries`, `NextBackOff` | [Opt-in mitigation](automation.md#request-budget): `--max-requests N` stops attempt N+1 before dispatch, including EOF retries. The SDK default is unchanged. |

## 9. Open questions (need a tenant or Okta confirmation)

1. Actual rate-limit buckets and values for the used paths, per token type and plan (see section 1 links).
2. Whether `/iam/assignees/users` plus `/users/{id}/roles` include group-derived admin roles as the Admin
   Console does.
3. System Log ingestion delay and retention per plan; `app unused --days 90` may read less than 90 days.
4. Lag of the `status eq` user filter and of the `profile.login` group-member search.
5. Devices endpoint availability by edition; policy simulation on Classic vs Identity Engine.
6. What a real 429 returns for `Date` and `X-Rate-Limit-Reset` behind the proxies in use (F1).
7. Which factor types `/users/{id}/factors` omits for a read-only caller (affects the MFA reading in section 6).

## References

The first two references were checked for bucket and header semantics. The remaining links are
for follow-up; no live tenant behaviour was verified.

- Rate limits: https://developer.okta.com/docs/reference/rate-limits/
- Monitor rate limits (headers, overlapping buckets, concurrency): https://developer.okta.com/docs/reference/rl2-monitor/
- Rate-limit best practices: https://developer.okta.com/docs/reference/rl-best-practices/
- Pagination and `Link` headers: https://developer.okta.com/docs/reference/core-okta-api/#pagination
- System Log API: https://developer.okta.com/docs/reference/api/system-log/
- Management API reference (Users, Groups, Applications, Roles, Policies): https://developer.okta.com/docs/api/openapi/okta-management/management/tag/User/
- Okta Go SDK: https://github.com/okta/okta-sdk-golang
