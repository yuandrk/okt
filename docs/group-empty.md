# `okt group empty`

Find visible groups for which Okta explicitly reports zero users. A group
with no members can still be assigned to apps or referenced in policies
and rules. **Zero users does not mean safe to delete.**

```sh
okt group empty
okt group empty --limit 100 -o json
okt group empty --after="$cursor" -o csv
```

## Reading a page

`result.scanned` counts all groups on the page. `result.groups` lists
`id`, `name` and `type` for groups with `_embedded.stats.usersCount` equal
to zero, sorted by name then ID within the page. Missing or null counts
are excluded and counted in `result.unknown_count`.

For example, if Okta returns three groups with counts of zero, five and
unknown, `scanned` is 3, `unknown_count` is 1 and only the first group
appears in `groups`. The command does not fetch individual member lists.

`--limit` bounds groups scanned, not matches (default 50, range 1–200).
If `truncated` is true, copy `next_cursor` unchanged into `cursor` and
resume even when `groups` is empty. Omit `--limit` to reuse its original
value. CSV writes `id,name,type` rows to stdout and JSON page metadata
to stderr. Success exits 0 with or without matches. Errors exit 2.

## Visibility and cost

Each page costs one [List all groups](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/group/other/listgroups)
request with `expand=stats` before retries. Browser sessions need
`okta.groups.read`. SSWS uses the token owner's permissions. Group admins
may not see `Everyone`. Statistics can lag, and pages are not a snapshot.

To investigate a specific group, use [`group members`](group-members.md)
and [`group apps`](group-apps.md) with its ID.
