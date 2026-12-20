# `okt user search`

Use this read-only command when a ticket gives only part of a name, email
address or login. If you already know the exact login or ID, use
[`okt user get`](user-get.md) instead.

```sh
okt user search 'nguy'
okt user search '@example.com' --limit 10 -o json
okt user search 'O’Connor' -o csv > matches.csv
```

Okta looks for the same literal substring in **any one** of `firstName`,
`lastName`, `email` or `login`. It does not combine fields or split a full
name into words. For example, try `Rivera` rather than `Sam Rivera` if
the given name and surname are stored separately. Matching ignores case
but distinguishes diacritics. `Jose` need not match `José`. The command
combines four `co` (contains) comparisons with the logical `or` operator
in one [Okta search expression](https://developer.okta.com/docs/reference/user-query/).

Okta's `co` operator requires **at least 3 characters**. `okt` counts
Unicode code points, not bytes, for this minimum. For example, `李明`
is two characters, so search for part of the email or login instead.
Shorter terms return `USAGE` (exit 2) without a request to Okta.

Supply one argument of at most 128 UTF-8 bytes without control characters
or surrounding whitespace. Quote spaces and shell metacharacters. The argument
is text, not an Okta expression. For a term beginning with a dash, put
options first and use `--` before the term.

## Reading results

The [Okta search index](https://developer.okta.com/docs/api/openapi/okta-management/management/tag/User/#tag/User/operation/listUsers)
can lag behind directory changes. An empty page does not prove that a user
does not exist. Confirm identity using the ID and login before investigating
an account. The command never picks a match for you.

JSON `result.users` contains `id`, `login`, optional `display_name` and
`status`. Email is searchable but is not returned as a separate field;
the login itself can be an email address. CSV writes the same four columns
to stdout and page metadata to stderr. A successful page, including an
empty list, exits 0. Invalid input or a failed read exits 2.

## Paging and cost

One invocation requests one page of up to `--limit` users (default 20,
range 1..200), sorted by login then ID within that page. When
`result.truncated` is true, pass `result.next_cursor` unchanged with the
exact original term. Omit `--limit` to reuse the original page size.

```sh
okt user search '@example.com' --after="$next_cursor" -o json
```

Pages are not a snapshot. Each page uses one `GET /api/v1/users` before
any SDK retries, without a second lookup for each match. Browser sign-in
requires `okta.users.read` and permission to read users. SSWS uses the
token owner's permissions.
