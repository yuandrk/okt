# `okt audit`

Review old recorded logins and factor enrollment evidence for the **same
page of active accounts**. This is not a tenant-wide compliance check.

```sh
okt audit
okt audit --days 90 --limit 10 --max-requests 11 -o json
okt audit --after="$cursor" -o json
```

## Read the two lists independently

The terminal summary applies to **this page only**. Check the UTC cutoff
and the counts of skipped accounts and unknown login dates before reading
the two lists. If a cursor is shown, more accounts remain to be reviewed
even when neither list contains a match.

- `result.stale_users` lists accounts whose recorded Okta `last_login` is
  strictly before `cutoff`. Each row includes `id`, `login`, `status` and
  `last_login`. This does not measure app activity or ongoing sessions.
- `result.no_active_factor_reported` lists `id`, `login` and `status` when
  the Factors API returned no `ACTIVE` factor. Read `result.caveat`: enrollment
  policy and the caller's client context can limit what Okta returns.
  **This is not proof that MFA is absent.**

An account can appear in both lists. For a distinct account count, take the
union of IDs rather than adding the list lengths. For example, a user with
an old login and an empty factor list appears twice but counts once.

`scanned` counts source rows on this page. `skipped_status` counts rows
not reporting `ACTIVE`; the status filter can lag. Active users without a
usable login date count toward `unknown_last_login`, not `stale_users`.
They still get a factor check. A missing date does not prove someone never
signed in.

## Paging and automation

`--days` defaults to 90 (1–3650). `cutoff` is the first page's UTC time in
whole seconds minus `days` × 24 hours. `--limit` bounds rows scanned, not
matches (default 10, range 1–20). If `truncated` is true, copy `next_cursor`
unchanged into `cursor` and continue **even if both lists are empty**.
Omit `--days` and `--limit` to reuse the original settings. The cutoff stays
fixed, but the reads are not an atomic snapshot. Use only `audit` cursors.

Exit 0 means the page completed, even with matches. In CI, inspect the JSON
lists and pagination fields instead of treating exit 0 as a clean audit.
Any failed read or exhausted budget exits 2 without a partial report.

For a one-page CI summary without logging account names or IDs:

```sh
page=$(okt audit --limit 10 --max-requests 11 -o json) || exit 2
printf '%s\n' "$page" | jq '.result | {
  scanned, skipped_status, unknown_last_login, truncated, caveat,
  distinct_accounts_to_review: ([.stale_users[].id, .no_active_factor_reported[].id] | unique | length)
}'
```

Browser sessions need `okta.users.read`. SSWS uses the token owner's
permissions. One shared user list request plus one sequential factor read
per active account costs up to 11 requests by default or 21 at the maximum
page size, before retries. `--max-requests` includes retries.

Use [`users stale`](users-stale.md) alone to avoid factor reads, or
[`users no-mfa`](users-no-mfa.md) for factor evidence alone. Those commands
also support CSV; `audit` supports text and JSON.
