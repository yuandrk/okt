# `okt group apps`

List the apps Okta reports as assigned to a group. For example, before
retiring a group, check which app assignments need review:

```sh
okt group apps 'Support - old'
okt group apps 'Support - old' --limit 50 -o json
okt group apps 'Support - old' --limit 50 --after="$cursor" -o json
```

Use a group ID or an exact, case-insensitive name. If the name is ambiguous
or the lookup might be incomplete, use the ID. The command never selects
the first of several candidates.

## Reading the result

In JSON, `result.group` identifies the resolved group. `result.apps` lists
the app ID, label, name (app key), status and sign-on mode when available.
`status` describes the **app**, not a user's provisioning or sign-in status.
For a specific person, check [`user access`](user-access.md) or
[`okt access check`](why.md). Group assignment alone does not prove effective access.

One invocation returns one page, sorted by label then ID. `--limit` defaults
to 20; the CLI accepts 1–200. Even if `apps` is `[]`, check `result.truncated`.
When true, set `cursor` to the exact `result.next_cursor` and repeat with
the same group and limit, or omit `--limit` to reuse the original size.
Pages are not an atomic snapshot. CSV (`-o csv`) writes
`id,label,name,status,sign_on_mode` to stdout and JSON metadata
(`group_id`, `truncated`, `next_cursor`) to stderr.

A successful read exits 0, including an empty page. A lookup, permission,
budget or page error exits 2. Do not interpret an error as no assignments.

## Permissions and request cost

Browser sessions need `okta.groups.read` and permission to read the group.
SSWS uses the token owner's permissions. Each successful page costs two
requests before retries: one group lookup, then
[`GET /api/v1/groups/{groupId}/apps`](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/group/other/listassignedapplicationsforgroup).
No member list or individual app reads are required.
