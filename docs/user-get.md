# Read a user and one page of groups

`okt user get <id-or-login> -o json` returns the user, lifecycle dates,
enrolled MFA factors and up to 20 groups visible to the caller. `--limit`
accepts 1..200 and applies only to groups. The command issues one logical
group list request. The SDK may retry that same request on HTTP 429, with
bounded retries; it never automatically fetches a second page. Groups are
sorted by name then ID **within** the returned page.

Shortcut: `okt user <id-or-login>` runs `user get` and accepts the same flags. A subcommand name always wins. For logins named `get`, `access`, `search`, `diff`, `timeline`, `troubleshoot`, `factors`, `devices` or `peers`, use `okt user get <login>` (for example, `okt user get search`). The JSON `command` is still `user get`.

`groups_total` is exact (including zero) only on a first page without a next
link. Okta does not provide a total here, so partial and resumed pages report
`null`, including the final resumed page. `groups` is always an array.
When `groups_truncated` is true, even on an empty page, copy `next_cursor`
unchanged and resume for the same user:

```sh
okt user get alice@example.com --after="$cursor" -o json
```

Omit `--limit` to reuse the original size; an explicit different size is
rejected. No `next_cursor` means there is no next page. This is not a snapshot:
membership may change between requests. User, dates and factors are read afresh.
The cursor belongs to the user ID returned by Okta, not the spelling of the
login, shortname or ID used for lookup.

For a single group, prefer `okt group members <group> --user <exact-login-or-id>`
when supported rather than scanning these pages. That search is eventually
consistent and unsupported for app-sourced groups (see [group members](group-members.md)).
`user get` is read-only and needs only `okta.users.read` with a browser session.

## Mermaid

`okt user get alice@example.com -o mermaid` prints a Mermaid flowchart of the user
and the groups on this page (paste it into GitHub, Notion or Obsidian Markdown).
Factors are not drawn. With `--after` an `earlier groups not shown` node says the first groups are missing. A truncated page adds a dashed "more groups not shown" node.
Labels are escaped and nothing is colored; errors go to stderr as in text mode.
It is for people: scripts and agents should use `-o json`.

```mermaid
flowchart LR
  u["alice@example.com (LOCKED_OUT)"]
  g1["Engineering"]
  u --> g1
  classDef bad fill:#f8d7da,stroke:#b02a37
  class u bad
```

## Tree

`okt user get alice@example.com -o tree` prints the user and groups as a tree for
reading in a terminal (the `Org:` line comes first, as in text mode):

```text
User: alice@example.com  ACTIVE
├─ Engineering
└─ … more groups not shown (use --after <cursor>)
```

A resumed page (`--after`) starts with `(earlier groups not shown)`; no groups
prints `(no groups)`. Colors follow text mode and are off with `--plain`, `NO_COLOR`
or a pipe. For scripts and agents use `-o json`.
