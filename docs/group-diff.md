# `okt group diff`

Compare the members of two Okta groups in both directions. For example,
before retiring a group, check who appears only in the old group:

```sh
okt group diff 'Support - old' 'Support - new'
okt group diff 'Support - old' 'Support - new' -o json
```

Each argument is a group ID or an exact, case-insensitive name. Use up to
256 UTF-8 bytes without surrounding whitespace, control or formatting
characters. Names can contain slashes. As with
[`group members`](group-members.md), use IDs when a name is ambiguous or
the name lookup might be incomplete. Browser sessions need `okta.groups.read`
and permission to read both groups and their members. SSWS uses the token
owner's permissions.

## Reading the result

The **first** argument is A and the **second** is B. In `result`:

- `group_a` and `group_b` identify the groups by `id`, `name` and `type`.
- `only_a` lists members of A not found in B. `only_b` is the reverse.
  Each list contains `{id, login}` entries sorted by user ID, or `[]`.
- `common_count` counts the user IDs present in both groups.

For example, if the old group contains Alice and Ben, and the new group
contains Ben and Chen, `only_a` contains Alice, `only_b` contains Chen and
`common_count` is 1. The comparison uses IDs, so a changed login does not
turn one person into two entries.

Exit **0** means the comparison completed, even when membership differs.
In automation, inspect both arrays rather than treating exit 0 as equality.
Exit **2** means the comparison failed; no partial differences are returned.

This compares membership visible to the caller. The reads are sequential,
not an atomic snapshot. Matching membership does not imply the same app
assignments, roles or effective access. To compare the groups of two users
instead, see [`user diff`](user-diff.md).

## Limits and API requests

The command reads up to 10,000 members **per group** and checks for overflow.
If either group exceeds that cap, it returns `GROUP_TOO_LARGE`. A single
page from `group members` is not a substitute for a complete list.

With one member page per group, two distinct IDs cost four requests before
retries. Passing the same ID twice costs two. Larger groups require more
pages (up to 200 members per request). Use `--api-stats` to measure actual
attempts or `--max-requests` to cap them. A budget stop is an error, not an
empty comparison.
