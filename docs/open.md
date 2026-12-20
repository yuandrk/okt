# `okt open`

Read-only. Prints the Okta Admin Console URL of a user, app or group and (by default) opens it in your browser. Nothing is written to Okta; one or two read requests resolve the reference.
Credentials: the SSWS token from the environment when `OKTA_ORG_URL`/`OKTA_API_TOKEN` is set; otherwise the browser session, which needs only the scope of the resolver: `okta.users.read` (`open user`), `okta.apps.read` (`open app`), `okta.groups.read` (`open group`).

```sh
okt open user <id|login> [--print]
okt open app <id|label> [--print]
okt open group <id|name> [--print]
```

The reference is resolved exactly like `user get`, `app members` and `group members` (`NOT_FOUND`, `AMBIGUOUS`, `USAGE` behave the same).

## Behaviour

- Default: print the URL and start the default browser, but only from a terminal (stdin, stdout, stderr) with text output and no `CI` marker; otherwise it behaves like `--print`. Tests inject the opener.
- In text mode the `Org:` line goes to stderr, so stdout is exactly the URL (safe for `| pbcopy` and `$(...)`).
- `--print` or `-o json`: print only, never start a browser. Scripts and AI agents must use this and hand the link to the human.
- If the browser cannot be started, the URL is still printed, a note goes to stderr and the exit code is 0.
- JSON: `{"kind":"user|app|group","id":"...","url":"https://..."}`.

## Admin host

`<sub>.<domain>` becomes `<sub>-admin.<domain>` for `okta.com`, `oktapreview.com` and `okta-emea.com` (the only clouds where the convention is verified); a host already `<sub>-admin.<domain>` stays. Any other host (a custom domain, `okta-gov.com`, `okta.mil`, `trexcloud.com`), or an org URL with a port, is a `USAGE` error before any output or Okta request: the Admin Console host is never guessed.

## Paths

| Kind | Path |
|---|---|
| user | `/admin/user/profile/view/<userId>` |
| group | `/admin/group/<groupId>` |
| app | `/admin/app/<appName>/instance/<appId>/` (`appName` is the app's `name`; anything outside `[A-Za-z0-9_-]` is `OKTA_API_ERROR` "unexpected app name") |

These are Okta's current Admin Console UI routes, not a stable API: they may change without notice.
