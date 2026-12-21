# `okt access check`

Check for access blockers using the user, app, assignment and MFA data
reported by Okta. This read-only command does not attempt a sign-in.

```sh
okt access check alice@example.com Slack
okt access check alice@example.com Slack -o json
```

Use `okt user access <user>` instead to list a user's application assignments.
Existing scripts can keep using `okt why <user> <app>`. This hidden command
runs the same checks and keeps `"command":"why"` in JSON. When migrating,
expect `"command":"access check"` on both success and error. The result
schema, reason codes and exit codes are unchanged.

Use a known login or user ID for the user. If an app label returns `AMBIGUOUS`,
confirm the intended app and retry with its ID.

## Result

Read `RESULT` for the overall verdict. In the `CHECK / STATUS / DETAILS`
table, each status describes **one check**, not effective access.

| Status | Meaning |
| --- | --- |
| `PASS` | The check passed. An active factor, for example, does not establish that it satisfies the app's policy. |
| `FAIL` | A confirmed blocker, such as a locked account. |
| `WARN` | A non-blocking finding, such as no active factor returned by Okta. |
| `SKIP` | The check was not requested or does not apply. |
| `UNKNOWN` | The available data is insufficient to decide. |
| `INFO` | The requested policy simulation returned evidence, not an access decision. |

For example, a locked user with no reported active factors has a `BLOCKED`
result. `USER_LOCKED_OUT` belongs under `BLOCKERS`; `NO_MFA_FACTOR` belongs
under `WARNINGS`. Unknown status codes appear under `INCONCLUSIVE` even
if another check confirms a blocker. `NO_BLOCKERS_FOUND` never guarantees sign-in.

For scripts or remediation guidance use `-o json`. Each entry in
`result.assessment.reasons` keeps its `code`, `message`, `remediation`,
`blocking` and `inconclusive` fields. `okt describe -o json` lists the codes.

Built-in first-party Okta apps (technical names `okta_enduser` and
`okta_browser_plugin`, matched exactly, never by label) need no assignment: `access check`
reports the informational, non-blocking `BUILT_IN_APP` instead of `NOT_ASSIGNED`.
Other blockers still apply and sign-in is not guaranteed.

## Policy simulation (`--policies`, opt-in)

```sh
okt access check alice@example.com Slack --policies -o json
```

Without the flag, the table shows `SKIP` for policy simulation. There is no
extra call, scope or JSON field. With it, `access check` adds `policy_simulation` (text: a "Policy simulation"
section) built from Okta's policy simulation: one read-only
`POST /api/v1/policies/simulate` (the only POST `okt` makes to the Okta Management API; the browser
sign-in separately posts to the OAuth token endpoint; the simulation changes
nothing in Okta). The request is one JSON object with the app instance ID
and the resolved user ID. Okta accepts a user ID **or** a list of group IDs
in the simulation context, not both. `okt` uses the user ID.

`policy_simulation.supplied_context.group_ids` remains an empty array for
compatibility, and `group_ids` appears in `not_supplied`. This means no
group list was sent, **not** that the user has no groups. The base access
assessment still reads group memberships and app group assignments.

- **Evidence, not a decision.** It lists the policies and rules Okta reports
  as matched, as evaluated, and as undefined, with their names,
  IDs and statuses. "Evaluated" or "matched" does not mean access is granted,
  and "unmatched" does not mean it is denied. It is not a prediction of a real sign-in.
- **Missing context.** IP address, network zones, device and risk are not
  supplied (`not_supplied`), so rules that depend on them can come back
  unmatched or undefined. `limitations` repeats this in every result.
- **The verdict is unchanged.** `verdict`, reason codes and the exit code come
  from user, app, assignment and MFA facts only, with or without the flag.
- **Needs** the scope `okta.policies.read` and an org where Okta offers policy
  simulation. A browser session gets that scope only after an explicit opt-in
  (`okt login --add-scope okta.policies.read`, see
  [browser-login.md](browser-login.md)); without it `--policies` fails with
  `INSUFFICIENT_SCOPE` before any Okta call. SSWS tokens (CI) cannot be checked
  locally: Okta decides.
- **Rejected simulation.** If Okta refuses the request (HTTP 400, 403, 404, 405 or
  501) the command fails with exit 2 and no partial output; the hint lists the
  possible causes (for example an Okta Classic org, a missing scope or permission).
  An error alone does not prove which engine the org runs.
- Evaluated entries keep Okta's own per-item `status` (an "evaluated" item can say
  `MATCH`); `okt` does not infer a result from which list an item is in. Okta may
  omit a policy or rule ID: it is then absent (never invented).
- Text output shows identical matched and evaluated lists once as `matched and evaluated`.
  If any rule, condition or other detail differs, both lists are shown. The policy
  type heading includes the overall status only when Okta reports it. JSON keeps
  both lists separate.
- An invalid app or user ID prevents the simulation request
  (`POLICY_SIMULATION_QUERY`, exit 2). There is no simulation-specific
  group count limit. Any simulation failure exits 2 without a partial
  assessment, even when the verdict would have been `BLOCKED`. Use plain
  `okt access check` for the verdict.
- Text and JSON only: `--policies` with `-o mermaid` or `-o tree` is a `USAGE` error.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | No blocker found |
| 1 | Verdict `BLOCKED` (confirmed) or `INCONCLUSIVE` (missing or unknown data) |
| 2 | Tool error: bad config, API failure, bad flags |

## Mermaid

`okt access check alice@example.com Slack -o mermaid` prints the access path as a Mermaid
flowchart: user, each granting group, app (the app node shows the verdict and the
blocking or inconclusive reason codes). A direct assignment is `user --> app`; an
unidentified source group is drawn as a dashed "source group not identified" node;
no assignment is a dashed edge labelled `not assigned`. Exit codes are the same as
for text and JSON (1 for `BLOCKED` and `INCONCLUSIVE`), and the diagram is still
printed. `NO_BLOCKERS_FOUND` is never drawn as "access works": the app node says
`(sign-on policies, network zones, device rules not checked)` and has no green style.
For scripts and agents use `-o json`.

```mermaid
flowchart LR
  u["alice@example.com (LOCKED_OUT)"]
  app["Slack: BLOCKED USER_LOCKED_OUT"]
  g1["Engineering"]
  u --> g1
  g1 --> app
  classDef bad fill:#f8d7da,stroke:#b02a37
  class app bad
```

## Tree

`okt access check alice@example.com Slack -o tree` prints the access paths as a tree for
reading in a terminal, then one `Verdict:` line with the blocking (or inconclusive)
reason codes. Exit codes are unchanged.

```text
User: alice@example.com  ACTIVE
├─ direct assignment ──▶ Slack
└─ Engineering ──▶ Slack
Verdict: NO_BLOCKERS_FOUND
  sign-on policies, network zones and device rules are not checked
```

Other paths: `a group (source not identified)`, `built-in app, no assignment needed`
and `✗ not assigned to <app>`. `NO_BLOCKERS_FOUND` is bold, never green. Colors are
off with `--plain`, `NO_COLOR` or a pipe. Non-blocking warnings (such as `NO_MFA_FACTOR`) are not
shown in the tree: use text or JSON for them. For scripts and agents use `-o json`.
