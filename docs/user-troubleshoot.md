# `okt user troubleshoot`

Start here when a user reports “I can't sign in.” This read-only report
combines the current account status, factors reported by Okta and recent
sign-in failures or sign-on policy denials. It suggests what to check next.
It does not test a password, start a session or determine effective access.

```sh
okt user troubleshoot alice@example.com
okt user troubleshoot 00u1abcd2EFGH3ij4k5L --since 90m --limit 20 -o json
```

Use the Okta user ID or login. `--since` defaults to `24h` unless set in
[configuration](configuration.md). Use a positive Go duration or whole days,
up to `7d`. `--limit` defaults to 10 and accepts 1..100. It applies to
the newest matching events **combined**, not to each event type or to factors.

## Reading a ticket

Read the current account details separately from events in the displayed
time window. When a source is marked as truncated, its count is a lower
bound. For example, a partial event history does not imply the factor
list is also partial. Suggested checks are not confirmed causes.

| Observation | What to check |
| --- | --- |
| `LOCKED_OUT`, `SUSPENDED` or `PASSWORD_EXPIRED` | Check the account status against the support process. The current status does not explain every earlier failure. |
| No active factor observed | Review [the reported factors](user-factors.md) and enrollment requirements. The Factors API is not a complete inventory of authenticators. |
| `user.session.start` with `FAILURE` | Compare the event time and reason with the user's report. A failure is not necessarily a wrong password. |
| `policy.evaluate_sign_on` with `DENY` | Review the sign-on policy and context for that attempt. This does not establish that an app assignment is missing. |
| No matching events | Check the window, identity and possible indexing delay. An empty result is not proof of a successful sign-in. |

For a specific app use [`okt access check`](why.md). To correlate recent administrative
changes with failures use [`okt user timeline`](user-timeline.md). Neither
factor counts nor a current `ACTIVE` status guarantee access.

## JSON result

- `user_id`, `login`, `status`: current directory values. `last_login` and
  `password_changed` are omitted if unavailable. A missing date is not
  evidence that the user never signed in or never changed a password.
- `factors`: `observed`, `active`, and `counts` grouped by `type` and
  `status` (`unknown` when missing). This summary excludes factor IDs and
  device profiles.
- `since` and `until` delimit the log window. `sign_ins.failures` and
  `sign_ins.denials` count the two event types above. `sign_ins.latest` is
  `null` or the newest matching event with `time`, `event_type`, `outcome`
  and optional `reason` and `hint`. No client details are requested.
- `truncated` is true when `factors.truncated` or `sign_ins.truncated` is
  true. Only the latter is affected by `--limit` and `--since`.
- `next_checks` is a list of suggested follow-ups. A successful report always
  includes at least one command, written with static placeholders such as
  `<user>` and `<app>` (never filled in with tenant data):
  - Failures or denials: `okt logs failures --user <user> --details`,
    suggested once. Details may contain personal data.
  - No active factors observed: `okt user factors <user>`.
  - No failures or denials and at least one active factor:
    `okt access check <user> <app>` for an app-specific follow-up.

  Lifecycle, partial-result and sign-on policy notes remain. The suggestions
  are not confirmed causes and do not claim that the user has or lacks access.
  `evidence` describes the limits of the report. Use the structured fields,
  not these messages, in CI.

## Data and limits

The user is resolved once. The Factors API is queried by the returned ID
(up to 200 factors). The [System Log](logs.md) query matches the resolved
actor ID or a usable current login. Login-only matches can be ambiguous if a
login was reassigned, and events recorded only under an old login may be
missed. Counts refer to events, not distinct sign-in sessions.

Browser sessions need both `okta.users.read` and `okta.logs.read`, plus the
corresponding admin permissions. SSWS uses the token owner's permissions.
Expect three Management API attempts for one log page, up to twelve before
retries. `--api-stats`, `--max-requests` and `--max-wait` apply normally.

Exit 0 means the report was collected, even when it shows problems or
truncation. Check `truncated` before interpreting counts. Exit 2 means a
tool error, including an unknown user, missing permissions or a budget
stop. A failed source does not produce a partial report.
