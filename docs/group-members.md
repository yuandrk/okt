# `okt group members`

Read-only. Lists a group's members, or prints a canonical snapshot for CI drift detection.
Credentials: the SSWS token from the environment (`OKTA_ORG_URL`, `OKTA_API_TOKEN`) when either variable is set; otherwise the browser session from `okt init`/`login`, which must have been granted `okta.groups.read` (the group lookup and its members (also with `--snapshot`)). A missing scope is `INSUFFICIENT_SCOPE` (exit 2, no request sent); see [browser-login.md](browser-login.md).

```sh
okt group members <group-id|name> [--limit 20] [--after="$cursor"] -o json
okt group members <group-id|name> --user <exact-login|id> -o json
okt group members <group-id|name> --snapshot
```

`<group>` is a `00g...` ID or the group name (case-insensitive exact match). Several matches, or only
prefix matches, are `AMBIGUOUS` (candidates `{id,name,type}`); no match is `NOT_FOUND`; a blank ref is `USAGE`. Name lookup (`q`) cannot paginate. If its single page contains
200 groups or has a continuation, uniqueness is unknown: retry with the group ID.

## Listing

`result` contains `group {id,name,type}`, `members [{id,login,status}]` (`[]` when empty),
`total`, `truncated`, and, when there is a next page, `next_cursor`. The default page size is 20
(`--limit 1..1000`). For the same group and **same limit**, set `cursor` to the exact returned `next_cursor`
and pass `--after="$cursor"`. Do not interpret the token as a URL or shell code. Tokens are at most
4096 bytes and must be nonblank and printable. Native requests use a fixed size `n = min(limit, 200)`;
a command makes at most `floor(limit / n)` membership page requests. For example, `--limit 450`
requests at most two pages of 200 (not a third page of 50 with a changed native limit).
A short or even empty page can have a continuation; stop only when `next_cursor` is absent.
Okta determines which members belong to each page; each returned page is sorted by login, then ID,
not globally sorted. Only the `after` value from Okta's next link is used, never its URL. No lookahead
item is consumed. Membership can change between requests: paging is not an atomic snapshot.

`total` is the group's `_embedded.stats.usersCount` from a separate ID-filtered `expand=stats`
request, not the number of results on this page. Zero is a count; `null` means unavailable
(missing stats or a group absent from the filtered list). The same rule applies to Everyone. A failed
stats request (including HTTP 403) fails the command. The count and page can reflect different times.

## Exact membership search

`--user` makes one server-side search after resolving the group. A `00u` ID followed by 17 ASCII
letters/digits is matched byte-for-byte; otherwise the complete login is matched case-insensitively.
`result.membership` is `matched` (with `member {id,login,status}`) or `not_reported` (no `member`).
Okta search is eventually consistent: a miss is **not proof of non-membership**. Errors are errors,
not negative answers. APP_GROUP search is unsupported; there is no full-scan fallback. Do not
combine `--user` with `--after`, `--limit` or `--snapshot`; `--after` also conflicts with `--snapshot`.

## CSV page export

`-o csv` (or `--output csv`) writes one bounded UTF-8 page to stdout, including
the header `group_id,member_id,login,status` even when empty. No additional
requests are made. On success stderr is a JSON object with `group_id`, `total`
(null if unknown), `truncated`, and `next_cursor` (empty when finished).
These files contain identity and membership data; store them privately.
Check the exit code before parsing either stream. Use separate files per page:

```sh
okt group members Admins --limit 100 -o csv >group-1.csv 2>group-1.meta || exit 2
cursor=$(jq -r '.next_cursor' group-1.meta) || exit 2
if [ -n "$cursor" ]; then
  okt group members Admins --limit 100 --after="$cursor" -o csv >group-2.csv 2>group-2.meta || exit 2
fi
```

In Excel, import the file as comma-delimited UTF-8 (it has no BOM) and
select **Text** for identity columns to avoid automatic conversion.
To reduce formula interpretation, CSV prefixes an apostrophe before values
starting with `=`, `+`, `-`, `@`, their fullwidth forms (`＝＋－＠`), or
control/formatting characters, even after leading whitespace. Spreadsheet
importers differ; use JSON when exact values are required. Text is unchanged.
`--user` and `--snapshot` are not lists and reject CSV.

## Snapshot (CI drift detection)

`--snapshot` reads the **complete** membership (`--limit` is ignored; more than 10000 members fails with
`GROUP_TOO_LARGE`, never a partial snapshot) and prints exactly the canonical bytes of
`snapshot.Marshal(group_id, member_ids)` (schema_version, group_id, sorted member_ids), not the JSON
envelope. `--output text` and `--output json` are ignored.

Stdout carries the snapshot or nothing. On any error (including usage errors, also with `-o json`) nothing
is written to stdout, the error is written to stderr as text (`Error [CODE]: message`) and the exit code is 2.

```sh
set -e
tmp=$(mktemp)
okt group members 00g1abcd2EFGH3ij4k5 --snapshot > "$tmp" || exit 2
mv "$tmp" snapshots/admins.json     # only reached when the snapshot succeeded
git diff --exit-code snapshots/admins.json   # non-zero = membership drifted
```

`--help` still prints help to stdout even with `--snapshot`. A duplicate member ID within one invocation (including across fetched pages) is treated as an inconsistent read (`OKTA_API_ERROR`): snapshot stdout stays empty; normal `-o json` returns an error envelope, never partial members.

Write to a temp file and check the exit code before touching the committed snapshot. Snapshots are identity
data: keep them in a private repository.
