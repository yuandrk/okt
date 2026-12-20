# `okt app link`

Read-only. Shows the direct sign-in (launch) link(s) of an app, as end users get them, for example to send to a user who asks how to open the app.
Credentials: the SSWS token from the environment (`OKTA_ORG_URL`, `OKTA_API_TOKEN`) when either variable is set; otherwise the browser session from `okt init`/`login`, which must have been granted `okta.apps.read`. A missing scope is `INSUFFICIENT_SCOPE` (exit 2, no request sent); see [browser-login.md](browser-login.md).

```sh
okt app link <app-id|label> [-o json]
```

`<app>` is resolved exactly as in [app get](app-get.md): a `0oa...` ID or the label (case-insensitive exact match); several or only prefix matches are `AMBIGUOUS`, no match is `NOT_FOUND`, a blank ref is `USAGE`. Exit 0 on success, 2 on tool errors; never 1.

**A launch link does not grant access.** Check for blockers with [`okt access check <user> <app>`](why.md) or list assignments with `okt app members <app>`.

## Source and validation

With a 20-character app ID, one `GET /api/v1/apps/{id}` supplies both app
identity and launch links. SDK retries count as additional attempts.
See the [bounded CI example](automation.md#check-launch-links-in-ci).

The links are the app's `_links.appLinks` (the end-user launch URLs, e.g. `https://<org>/home/<app>/<app-id>/<link-id>`). The links come from the authenticated Okta API for this org, so they are not dropped by host: orgs with a custom domain get launch links on that domain. Each kept link has `org_host`: `true` when its host (and port) equals the configured org URL's (case-insensitive), `false` otherwise (custom domain?). Only malformed or unsafe links are dropped and counted in `links_dropped` (not `https`, credentials, opaque URL, empty host, spaces or control characters, non-ASCII host); a dropped link is never printed. At most 20 links are shown (`links_truncated` is true when more valid ones exist). Names are sanitized.

An app without launch links (hidden from the dashboard, API service apps) returns `links: []` and a `note`. If every link was dropped, the note says "N link(s) were dropped as malformed (not https or invalid URL)" instead. Built-in apps behave as Okta reports. `app get` output is unchanged.

## Result (JSON)

```json
{"app": {"id": "0oa1abcd2EFGH3ij4k56", "label": "Slack", "name": "slack", "status": "ACTIVE"},
 "links": [{"name": "Slack", "href": "https://example.okta.com/home/slack/0oa1abcd2EFGH3ij4k56/aln1", "org_host": true}],
 "links_dropped": 0, "links_truncated": false}
```

`links_dropped`, `links_truncated` and `note` are omitted when empty/false/not applicable.

## Text

After the `Org:` line, exactly one link is printed as the bare URL on its own line (easy to copy). Several links are printed one per line as `name  href`; a link whose host differs from the org gets "  (host differs from the org URL — custom domain?)" on that line. For a single link with a different host the URL stays alone on stdout and the note goes to stderr. No links prints the note.
