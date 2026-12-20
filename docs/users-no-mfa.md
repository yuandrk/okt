# `okt users no-mfa`

List `ACTIVE` accounts for which Okta's Factors API returned **no factor
with status `ACTIVE`**. Use the list to prioritize follow-up, not to certify
MFA coverage or decide whether a user can sign in.

```sh
okt users no-mfa
okt users no-mfa --limit 5 --max-requests 6 -o json
okt users no-mfa --after="$cursor" -o csv
```

## What a match means

An empty factor list and a list containing only pending or other non-active
factors both qualify. Neither proves MFA is absent.
[Okta's List all enrolled factors API](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/userfactor/other/listfactors)
returns only factors marked required or optional by the highest-priority
applicable enrollment policy. The administrator's client conditions, such
as network zone, can change which policy applies. Conversely, an active
factor does not prove that MFA is enforced for a particular application.

For an individual review, inspect [`okt user factors`](user-factors.md)
and check the relevant policies. The individual lookup has the same
visibility limits.

## Reading the report

In JSON, `result.users` contains only `id`, `login` and account `status`.
`scanned` counts all rows on the source page. `skipped_status` counts rows
not reporting `ACTIVE`; the status filter can lag. `caveat` explains the
visibility limit. CSV writes matching rows to stdout and JSON metadata,
including the caveat, to stderr.

`--limit` bounds users scanned, not matches (default 10, range 1–20).
Even when `users` is empty, check `truncated`. If true, copy `next_cursor`
unchanged into `cursor` and resume with `--after`. Omit `--limit` to reuse
the original size. Each invocation reads one page, not an atomic snapshot.

## Permissions and cost

Browser sessions need `okta.users.read`. SSWS uses the token owner's
permissions. One user list request plus one sequential factor request per
active row costs up to 11 requests by default or 21 at the maximum page
size, before retries. `--max-requests` also counts retry attempts.

Success exits 0 with or without matches. A failed factor lookup, unexpected
factor status, incomplete factor list or exhausted budget aborts the page
with exit 2. No partial list is returned. A permission error must never
count as an empty factor list.
