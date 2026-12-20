# Rate-limit behavior audit (okta-sdk-golang v9.0.0)

Scope: how the pinned SDK, as configured by `internal/okta/sdk_config.go`,
reacts to HTTP 429 and related failures, and how `SDKReader` classifies the
result. This is characterization, not endorsement: where the observed result
looks wrong it is listed under [Findings](#findings).

**After the audit:** the observations below describe the pre-fix baseline.
The adapter tests now expect `ErrRateLimited` for a final 429 with unusable
headers (F1) or an SDK timeout during the ensuing wait (F7). Caller cancellation
or deadline takes precedence (F2), even during backoff. The SDK itself and
its retry policy are unchanged.

**Transport accounting (F4, partial):** SSWS and OAuth Management API readers
count calls to the underlying `RoundTripper`, including SDK retries and attempts
that fail without a response. These are not counts of logical SDK operations,
requests guaranteed to reach Okta, or TCP connections. A retry inside the
underlying transport is not a separate `RoundTrip`. Browser sign-in and token
exchange are outside this counter. Counting alone makes no extra requests
and does not stop retries. The optional [request budget](automation.md#request-budget)
blocks dispatch after N attempts, including EOF retries (F6). A blocked
attempt is not counted. This cap does not bound total waiting time (F5).

`SDKReader.HTTPStats()` returns an independent snapshot. `Attempts` counts
starts, including work in flight. `RateLimited` counts 429 responses, not
commands that failed. `TransportFailures` counts attempts without a response.
`Last` holds only the last completed attempt, not a history. A failure clears
prior response data. Limit, remaining and reset (Unix seconds) describe that
one response only, not available tenant quota. Zero is valid; missing, duplicate,
negative, malformed or overflowing values are unknown. Only unsigned decimal
digits are accepted, so `0` is known but `-0` is not. The snapshot contains
no URLs, identifiers, tokens, raw headers or error messages.

## Evidence and reproduce

- Tests: `internal/okta/rate_limit_audit_test.go` (`TestAudit*`).
- Traffic: no tenant or real credentials. Two isolated setups:
  - `httptest` TLS servers on loopback, for retry counts, statuses and auth
    headers. Waits are avoided by sending `Date` plus an
    `X-Rate-Limit-Reset` at or before `Date` (SDK wait = `reset - date + 1` s,
    so `reset = date - 1` is 0 s and an older reset is negative, which fires
    immediately). Shared header captures are mutex-guarded.
  - An in-memory `http.RoundTripper` (`auditTransport`) run inside Go
    `testing/synctest` (virtual time), for everything that involves a future
    wait, cancellation, a deadline, SDK-internal timeout, header-parse errors
    and EOFs. For `TestAuditServerTimeout`, the transport waits for the
    request context to expire instead of racing a real server response
    against the caller's deadline. For cancellation during backoff, a cancel
    is issued only after `synctest.Wait()` shows the 429 has been fully handled
    and the SDK is parked in its backoff select. The reader is built outside the
    bubble because the SDK's token cache starts a janitor goroutine that never exits.

```sh
go test -race -count=1 -run TestAudit -v ./internal/okta
```

SDK source inspected: `okta/client.go` (`do`, `doWithRetries`,
`Get429BackoffTime`, `oktaBackoff`) and `github.com/cenkalti/backoff/v5`
`Retry`.

## Reactive retries vs proactive handling

| Mechanism | SDK switch | oktool setting | Effect |
|---|---|---|---|
| Reactive: retry after a 429 response | `RateLimit.MaxRetries` | default 2, `NoRetries`/negative = 0, capped at 10 | Repeats the same request after waiting until the advertised reset. |
| Proactive: remember `X-Rate-Limit-Remaining`, sleep before the next request when it is 0 | `RateLimit.Enable` | `false` | Not used. `TestAuditProactiveLimiterDisabled`: a 200 saying `Remaining: 0`, reset in one hour, is followed by an immediate second request. |

So oktool never slows down ahead of a limit; it only reacts once Okta has
already refused a request.

## Observed behavior (pinned by tests)

| Scenario | Server requests | Result |
|---|---|---|
| Endless 429, default options | 3 (1 + 2 retries) | `ErrRateLimited`, `APIError` status 429 |
| `NoRetries` / `MaxRetries: -1` | 1 | `ErrRateLimited` |
| `MaxRetries` 1 / 4 | 2 / 5 | `ErrRateLimited` |
| `MaxRetries` 50 | 11 (clamped to 10 retries) | `ErrRateLimited` |
| 429, 429, then 200 (default) | 3 | success |
| Reset in the past (negative wait) | 2 | success, no real wait |
| Missing/malformed `Date` or `X-Rate-Limit-Reset` (6 variants) | 1 | `ErrAPI`, text `request failed` (see F1) |
| Wait for a 25 s reset, then 200 (virtual time) | 2 | attempts exactly 25 s apart (`reset - date + 1`) |
| Cancel while parked in a 25 s wait (virtual) | 1 | returns at once (0 virtual time); `ErrAPI` `request failed`, caller ctx is `Canceled` (F2) |
| Caller deadline 5 s during a 25 s wait (virtual) | 1 | returns at exactly 5 s; `ErrAPI` `request failed`, caller ctx is `DeadlineExceeded` (F2) |
| No caller deadline, repeated 25 s waits (virtual) | 2 (t=0 and t=25 s) | cut at exactly 30 s by the SDK's own timeout; `ErrAPI` `request failed`, caller `ctx.Err()` is nil (F2/F7) |
| 7 synthetic `io.EOF` then 200, default options | 8 | success; EOF retries have no wait and no response (F6) |
| 3 synthetic `io.EOF` then 200, `NoRetries` | 4 | success; `NoRetries` does not limit EOF retries (F6) |
| 401 / 403 / 500 / 503 with `MaxRetries: 5` | 1 | `ErrUnauthorized` / `ErrForbidden` / `ErrAPI` / `ErrAPI`, never retried |
| Server never answers, 300 ms context | 1 | `context.DeadlineExceeded`, not retried |
| 429 then 200 in SSWS and Bearer mode | 2 | one `Authorization` header per request, identical on the retry (`SSWS <t>` / `Bearer <t>`) |

Retry marker headers: the SDK adds `X-Okta-Retry-For` (previous
`X-Okta-Request-Id`) and `X-Okta-Retry-Count` on each retry. They are appended,
not replaced, so the third attempt carries `1,2` and `req-audit,req-audit`.

## Reset, backoff and timeouts

- With `--max-wait`, the transport checks each proposed delay against the
  remaining allowance before handing control back to the SDK. The SDK alone
  sleeps and retries. A terminal 429 costs no delay. An EOF after a 429 can
  reuse the previous delay, so it must be budgeted again.
- With that flag only, the transport drains up to the same 4096 bytes of a
  429 body as SDK v9.0.0. If reading fails, it stops the call as a 429 instead
  of letting the SDK retry with an earlier delay and no retry-count increment.
  Recheck both behaviors when upgrading the SDK.
- Wait before a retry = `X-Rate-Limit-Reset - Date + 1` seconds, using the
  server's `Date`, so local clock skew does not matter. It is capped at
  `maxBackoffSeconds` (30 s). There is no jitter and no exponential growth.
- For repeated 429s with valid headers, the SDK stops once `retryCount > MaxRetries`,
  giving at most `MaxRetries + 1` requests before a deadline intervenes.
- Only HTTP 429 is retried (plus `io.EOF` transport errors inside the SDK).
  5xx, 401, 403 and client timeouts are not.
- Timeout interplay (observed in virtual time):
  - `requestTimeoutSec` (30 s) is a context timeout wrapped around the whole
    SDK call, retries and waits included. `TestAuditSDKInternalTimeoutDuringSecondWait`:
    with two 25 s waits the second attempt happens at t=25 s and the call ends at
    exactly t=30 s with no third attempt.
  - Each wait can be up to 30 s (the cap), so a 429 with a near-30 s reset
    already consumes the budget; a further 429 cannot be waited out. The call
    then ends through the deadline path in F2. A wait capped at exactly 30 s
    coincides with the timeout; that tie is deliberately not pinned.
  - Caller deadline vs SDK-internal timeout: both produce the same adapter
    error. They differ only outside the adapter: for a caller deadline or
    cancel `ctx.Err() != nil`; for the SDK-internal 30 s timeout the caller's
    `ctx.Err()` is nil. Both tests assert that distinction.
  - The HTTP client's own 2 min timeout applies per attempt and is never the
    binding limit here.
  - All attempts and waits share one 30 s budget. In F7, the first wait used
    25 s and the second was interrupted after 5 s. A real network timeout
    racing the wait was not tested.
  - A caller context shorter than 30 s wins over all of this.

## Findings

These describe the pinned behavior; none is fixed by this change.

- **F1: header problems hide the 429.** If `Date` or `X-Rate-Limit-Reset` is
  absent or unparsable (the SDK needs an RFC 1123 GMT date and an integer
  reset), the SDK aborts without retrying and without a response. oktool
  reports `ErrAPI` / `request failed` (exit-code class "tool error", JSON code
  for generic API errors) instead of `ErrRateLimited`. The status and Okta
  code are lost. Proxies or gateways that strip these headers trigger this.
  Evidence (`TestAuditF1DirectSDKHeaderParseErrors`, six variants, SDK called
  directly via `Execute()`): the SDK returns an error whose text is
  `date header is missing or invalid: ...` or
  `X-Rate-Limit-Reset header is missing or invalid: ...`, and a nil
  `*http.Response`, although the transport observed one 429. The adapter
  then returns plain `ErrAPI`, not even an `*APIError`.
  Why string matching cannot fix it: `noResponseErr` maps the exact text
  `too many requests` to `ErrRateLimited`. That text appears only when retries
  are exhausted with valid headers (`TestAuditF1ExhaustedRetriesTextOnly`:
  also a nil response). The header-parse errors carry different, SDK-internal
  and version-dependent wording, so the only reliable 429 signal is the status
  code seen by the HTTP transport.
- **F2: cancellation or deadline during the backoff wait is not matchable.**
  The SDK returns a flat `context canceled` / `context deadline exceeded`
  text error without a response. `noResponseErr` only recognizes these when
  they follow a quoted URL, so the result is `ErrAPI`, not
  `context.Canceled` / `context.DeadlineExceeded`. A timeout in flight
  (`TestAuditServerTimeout`) is classified correctly. Multi-step code that
  checks `ctx.Err()` itself (for example `paginate`) is unaffected; a single
  call site that only inspects the returned error would mislabel a Ctrl+C
  during a rate-limit wait as an API failure.
- **F7: SDK-internal timeout looks like F2.** After 30 s of cumulative
  waiting the SDK cancels its own derived context; the caller's context is
  untouched. The adapter output is identical to a Ctrl+C (`ErrAPI`), and a 429
  that persisted for 30 s is not labelled as rate limiting.
- **F3: retry headers accumulate.** Harmless today, but visible to Okta as a
  growing list on every retry.
- **F4: partial fix.** [`--api-stats`](automation.md#api-statistics) exposes
  attempt, 429 and transport failure counts and the last attempt's rate-limit
  observations. It does not separate retries from initial requests or measure
  SDK wait time.
- **F5: opt-in mitigation.** Each SDK call still has its own retry count
  and 30 s deadline. [`--max-wait`](automation.md#retry-wait-budget) caps
  the sum of scheduled retry delays across calls. It does not impose an
  overall deadline or replace the SDK retry loop.
- **F6: the 429 counter is not a general retry budget (verified).**
  In SDK `client.go`, `doWithRetries` returns a retryable `io.EOF` error before
  incrementing `retryCount`, and `NextBackOff` checks only that counter.
  `TestAuditF6EOFRetriesExceedDefaultAttempts`: 7 synthetic EOFs then a 200
  take 8 attempts with default options and no backoff. Only the eighth
  attempt returns an HTTP response.
  `TestAuditF6EOFRetriesIgnoreNoRetries`: `NoRetries` still allows 4 attempts.
  **Inference, not tested:** persistent EOFs could cause immediate retries
  until the call deadline. Only finite in-memory sequences were tested.
  Count attempts at the transport rather than deriving a cap from `MaxRetries`.

## Recommendations for separate changes

Start with error classification, then measure before introducing limits.

1. **Classify F2.** Treat a context error observed on the caller's `ctx`
   (`ctx.Err() != nil`) as the winner in `wrapErr`/`noResponseErr`, as
   `paginate` already does. Smallest change with the clearest user-facing
   effect (correct Ctrl+C and caller-deadline messages). The SDK-internal 30 s
   timeout (F7, `ctx.Err() == nil`) needs separate handling, for example the
   transport-observed 429 from item 2.
2. **Classify 429 from the transport, not from SDK text.** Only after checking
   the caller's `ctx.Err()` in step 1, consider `ErrRateLimited` for F1 and F7
   if the final attempt returned 429 but the SDK discarded the response.
   Use a per-call `http.RoundTripper` recorder; clear stale status on each attempt.
3. **Count attempts and observe limits.** The same wrapper can count attempts
   (including responseless EOF attempts, F6) and collect `X-Rate-Limit-*` values
   for opt-in `--api-stats`. It cannot measure SDK sleep time exactly: gaps
   between requests also include other work.
4. **Per-command request budget, counted at the transport.** `MaxRetries` does
   not bound EOF retries (F6). Decide a maximum request count and total
   wall-clock per command (for example from the counter in item 3) before
   considering proactive limiting; fan-out commands are the likely first
   consumers.
5. **Revisit proactive handling only with data.** Do not treat the last GET's
   headers as a global quota. [Okta buckets](https://developer.okta.com/docs/reference/rate-limits/)
   may overlap. On a [concurrent limit error](https://developer.okta.com/docs/reference/rl2-monitor/),
   both limit and remaining are zero and reset is only an estimate.
6. **Keep a pinned-SDK canary.** These tests fail on SDK upgrade if retry
   counts, header handling or error text change; review the findings then.
