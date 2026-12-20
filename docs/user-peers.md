# okt user peers

`okt user peers <user> [--min-shared 1] [--top 10] [-o json]` lists users who
share groups with one user. It is a lead for "who is similar to this person?",
**not proof of equal access**: only group membership visible to the read-only
caller is compared, not app assignments, roles, policies or effective access.
Read-only. Scopes: `okta.users.read` and `okta.groups.read`.

`<user>` is resolved exactly as in `user get`.

## What is counted

For each peer, the number of **distinct group IDs** shared with the user, among
the groups and members that were actually read. Peers are ranked by that count
(descending), then by login, then by ID. Text and JSON both state the criterion
and the threshold.

- The user and repeated members of one group are never counted.
- Group `Everyone` (Okta's built-in all-users group, matched by that exact
  name) is skipped and not counted; the number skipped is reported.
- No other users are looked up; peer `login` and `status` come from the member
  pages.

## Bounds (fixed)

| Bound | Value |
|---|---|
| User's groups read (one page, no continuation) | 20 |
| Members read per scanned group (one page) | 200 |
| `--min-shared` | 1..20, default 1 |
| `--top` | 1..100, default 10 |

Invalid flag values are `USAGE` errors before any request.

## Completeness

- `source_incomplete`: true when Okta indicated continuation (a next
  cursor, also on a short or empty page) for the user's groups
  (`user_groups_incomplete`) or for the members of any scanned group
  (`groups_members_incomplete` counts them). Subsequent pages are not read, and
  a cursor does not prove how many more groups or members exist. Counts are then **lower bounds**, and peers
  may be missing or ranked too low.
- `display_truncated`: true when more peers matched than `--top` shows
  (`peers_matching` is the number before the cut).
- `truncated`: true if either is true.

## Errors

Any read error (including a missing identifier in a response) exits 2 with no
partial result. A completed run exits 0, also with no peers.

## Example

```json
{"schema_version":"1","command":"user peers","ok":true,"result":{
 "user":{"id":"00u1","login":"alice@example.com"},
 "criterion":"distinct group IDs shared with the user, observed in the bounded reads",
 "min_shared":1,"top":10,
 "limits":{"max_user_groups":20,"max_members_per_group":200},
 "groups_scanned":2,"groups_skipped_everyone":1,"user_groups_incomplete":false,
 "groups_members_incomplete":0,"source_incomplete":false,
 "peers_matching":1,"display_truncated":false,"truncated":false,
 "peers":[{"id":"00u2","login":"bob@example.com","status":"ACTIVE","shared_count":2,
  "shared_groups":[{"id":"00g1","name":"Engineering"},{"id":"00g2","name":"Oncall"}]}],
 "note":"Shared groups are a lead, not proof of equal access: ..."}}
```
