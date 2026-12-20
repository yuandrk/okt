# `okt admins`

Read-only. "Who has admin roles in this org?" Lists the users Okta reports as role assignees, with their roles.
Credentials: the SSWS token from the environment (`OKTA_ORG_URL`, `OKTA_API_TOKEN`) when either variable is set; otherwise the browser session from `okt init`/`login`, which must have been granted `okta.roles.read` and `okta.users.read` (roles (assignees and role assignments) and the login and status of each admin). A missing scope is `INSUFFICIENT_SCOPE` (exit 2, no request sent); see [browser-login.md](browser-login.md).
The token must belong to an admin who can read roles; otherwise the error is `FORBIDDEN`.

```sh
okt admins [--limit 50] -o json
```

## Result

`admins [{id, login, status, roles [{type, label, assignment_type, role_id?}]}]`, `truncated`.
Admins are sorted by login then id, roles by type (then label, assignment type, role id). Lists are `[]`
when empty, never null. `assignment_type` is `USER` (assigned to the user) or `GROUP` (via a group).
Custom roles have `type: CUSTOM`, the role `label` and `role_id`; resource-set and permission detail are not read.

## How it reads Okta

1. `GET /api/v1/iam/assignees/users` ("List all users with role assignments"), at most `--limit` (1..200,
   default 50) users plus one lookahead item to set `truncated`. Pagination is fail-closed: a repeated or
   malformed cursor, conflicting next links, a duplicate or empty user ID is `OKTA_API_ERROR`.
   The SDK model of this endpoint (`RoleAssignedUser`) carries only `id` and `orn`, and its next link is in the
   body (`_links.next.href`). Neither the SDK nor the Okta reference says whether users whose only role comes
   from a group are listed, so treat the list as "assignees Okta reports", not as a proof of completeness.
2. For each kept user, sequentially: `GET /api/v1/users/{id}/roles` (roles, direct and via groups, with
   `assignmentType`) and `GET /api/v1/users/{id}` (login and status; the assignee model has neither).
   Total calls: pages + 2 × users, so at most about 400 near the maximum. It is slow there. The SDK retries
   429 itself; if it gives up, the result is `RATE_LIMITED`.
3. Any error, malformed role (empty type, assignment type not USER/GROUP), or a user that disappears between
   the calls is an error with no partial result.

`truncated: true` means Okta reports more assignees; which ones were kept is Okta's order, so it is not a stable
sample. Rerun with `--limit 200` at most.

## Not covered

- API service apps and OAuth clients that hold roles are not users and are not listed.
- Resource sets, role targets and permissions are not read.
- This is the role assignment list Okta reports, not proof of what an admin can do right now: user status
  (see `status`) and sign-on policies still apply.
