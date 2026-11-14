# Authenticated web sessions (authorized testing)

Guardski does **not** create accounts, accept terms, solve MFA, or obtain sessions on its
own. An operator logs in with their own account, exports the session material, stores it in
a `0600` file, and registers only a reference. Guardski then uses that material inside the
registered scope for GET-only checks.

This is the supported way to test authenticated areas of an application you own or are
explicitly authorized to assess. A bug bounty/VDP policy may still prohibit automated
testing; the policy always wins.

## Workflow

```sh
# 1. Log in yourself and export cookies/headers.
#    Accepted: JSON, Playwright storage-state cookies, Netscape cookies.txt, or raw headers.
chmod 600 ~/engagements/acme/session-low.json

# 2. Register a reference, never the value.
uv run guardski --config engagement.toml credential add acme-low \
  --kind web_session --scope app.acme.test --scope acme.test \
  --ref file:/Users/you/engagements/acme/session-low.json \
  --actor you

# 3. Validate the material without printing secrets.
uv run guardski --config engagement.toml session check --credential acme-low

# 4. See which headers would be sent to one in-scope URL.
uv run guardski --config engagement.toml session headers \
  --credential acme-low --url https://app.acme.test/dashboard

# 5. Compare a low-privilege and a high-privilege session.
uv run guardski --config engagement.toml session diff \
  --baseline acme-low --candidate acme-admin \
  --urls engagement-urls.txt --output runs/acme/authz-diff
```

`session diff` exits `1` when it finds any `candidate_more_access`, so it can gate a
pipeline. It exits `0` otherwise. Operational errors still exit `2`.

## Capturing a session with a browser

With the optional browser extra installed, you can let Guardski open a browser, log in
yourself, and save the resulting storage state instead of exporting it by hand:

```sh
uv sync --extra browser
playwright install chromium

uv run guardski --config engagement.toml session capture \
  --url https://app.acme.test/login \
  --scope app.acme.test \
  --output ~/engagements/acme/session.json \
  --credential acme-low --actor you
```

The browser opens headed. Guardski waits for you to log in (including MFA) and press Enter,
then writes cookies and localStorage origins to a `0600` file and registers only the
`file:` reference. It never enters credentials, solves MFA, reads a browser profile, or
prints cookie values. `--allow-private` is required for an owned lab. The same file works
with `session check`, `session headers`, `session diff`, and the `browser.*` actions. See
[scoped browser testing](browser.md).

## Accepted material

### JSON

```json
{
  "headers": {"Authorization": "Bearer ...", "X-Researcher": "you"},
  "cookies": [
    {"name": "sid", "value": "...", "domain": "app.acme.test", "path": "/", "secure": true}
  ]
}
```

Playwright storage state is accepted for its `cookies` array; `localStorage` and
`IndexedDB` are not replayable as HTTP headers and are ignored. Export the cookie jar if the
application keeps its bearer token only in browser storage.

### Netscape `cookies.txt`

The standard seven tab-separated fields. `#HttpOnly_` and comment lines are ignored.

### Raw headers

One `Name: value` per line, for example:

```
Authorization: Bearer ...
X-CSRF-Token: ...
```

`Host`, `Content-Length`, `Content-Type`, `Connection`, `Transfer-Encoding`, `Upgrade`,
`TE`, `Trailer`, and `Proxy-Authorization` are rejected. Values containing CR/LF are
rejected.

## Enforcement

- Every URL host must match the credential's registered `scope` (exact host or true
  subdomain; IPs and CIDRs are supported). Suffix-confusion hosts are rejected.
- Cookies are filtered by domain, path, `Secure`, and expiry before use.
- Link-local, multicast, unspecified, and cloud metadata addresses are always blocked.
- Loopback/private addresses require `--allow-private`, intended for owned labs.
- `session diff` is GET-only. It does not follow redirects, submit forms, or modify data.
- Response bodies are hashed and discarded; reports contain status, content type, length,
  and SHA-256, never body content.
- URL query values are redacted by default; `--keep-query` is explicit.

## Interpreting a diff

| Verdict | Meaning |
| --- | --- |
| `same` | Both sessions received the same 2xx body hash |
| `candidate_more_access` | Baseline got 401/403, candidate got 2xx — a lead, verify manually |
| `candidate_less_access` | Baseline got 2xx, candidate got 401/403 — expected or a session problem |
| `content_differs` | Both got 2xx but bodies differ — possible role-specific data or noise |
| `no_difference` | Same non-2xx outcome |
| `skipped` | URL outside scope, unsupported scheme, or blocked destination |
| `error` | Network/TLS error |

`candidate_more_access` is not a confirmed vulnerability. Re-check it with the
application's own authorization model, capture the minimum evidence, and stop once impact
is demonstrated. Never use a higher-privilege session to read data you do not need.

## Limitations

- No browser execution, JavaScript challenge solving, MFA, or login automation.
- No `localStorage`/`sessionStorage`/IndexedDB token replay.
- No POST/PUT/PATCH/DELETE, CSRF-token rotation, or multi-step workflows.
- Sessions expire; re-export and re-register when the application invalidates them.
- This is not a substitute for an application assessment. It is an authorization-difference
  smoke test against an explicit URL list.

## Legal boundary

Use this only against systems you own or are explicitly authorized to test. A public VDP,
bug bounty program, or `security.txt` is not blanket permission; read its scope and testing
rules. Guardski will not create an account, accept terms, or represent a researcher
identity on your behalf.
