# `okt user diff`

Read-only. "How do Alice's and Bob's groups differ?"

```sh
okt user diff <a> <b> -o json
```

Compares the two users' complete group memberships in both directions.

## Result

`result` has `user_a`, `user_b` (`id`, `login`), `only_a`, `only_b` (`id`, `name`;
sorted by `id`, unique, `[]` when empty) and `common_count`.

It compares group membership visible to the read-only caller only: not app
assignments, roles, policies or effective access, and not an atomic snapshot (the
lists are read one after another). Nothing is changed in Okta.

A completed comparison exits 0 even when groups differ; any lookup error exits 2
with no partial result.
