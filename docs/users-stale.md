# `okt users stale`

Find active accounts whose last recorded Okta login is older than a
threshold. Use this as a review list, not a reason to disable accounts.
Okta's `lastLogin` does not measure ongoing sessions or activity inside apps.

```sh
okt users stale
okt users stale --days 60 --limit 200 -o json
okt users stale --days 60 --limit 200 --after="$cursor" -o json
```

`--days` defaults to 90 (1–3650). The first page sets `cutoff` to the
current UTC time in whole seconds minus that many 24-hour periods. Only
`ACTIVE` users with `last_login` **strictly before** the cutoff match.
A login exactly at the cutoff does not match. A missing date does not
establish that someone never signed in.

## Reading a page

Each invocation reads one page using the same `ACTIVE` filter as
[`users --status ACTIVE`](users.md). `--limit` bounds **rows scanned**,
not matches (default 50, range 1–200). JSON `result` includes:

- `days` and `cutoff`: the threshold used across pages.
- `scanned`: all rows on this page, including nonmatches.
- `skipped_status`: rows not reporting `ACTIVE`.
- `unknown_last_login`: active rows without a usable login timestamp.
- `users`: matching rows with `id`, `login`, `status` and `last_login`,
  sorted by login then ID within the page.
- `truncated`: if true, pass `next_cursor` unchanged as `--after` **even
  if `users` is empty**. Keep the same days and limit, or omit both to
  reuse them. The cutoff stays fixed.

For example, a page with 50 recent logins and a next page reports
`scanned: 50`, `users: []` and `truncated: true`. It says nothing about
older logins on later pages. CSV writes matching rows to stdout and JSON
page metadata to stderr. A successful read exits 0 with or without matches;
an error exits 2.

Browser sessions need `okta.users.read`. SSWS uses the token owner's
permissions. Expect one request per page before retries, with no individual
user or System Log requests. Results reflect the caller's visibility;
the status filter can lag and pages are not an atomic snapshot.
