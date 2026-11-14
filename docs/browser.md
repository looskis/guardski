# Scoped browser testing (opt-in)

Guardski can drive a real Chromium session for authorized application testing: rendering
JavaScript apps, replaying an operator's authenticated session, capturing console/DOM
evidence, and proving a reflected/DOM XSS with a title-only canary. It is a transport, not
a license — every request goes through the same scope gate as the HTTP session tool.

The engine is optional:

```sh
uv sync --extra browser
playwright install chromium
```

Nothing is downloaded at runtime by Guardski. Install the browser before disconnecting.

## Scope enforcement

- Every navigation and subresource is intercepted. A URL whose host is outside the
  registered scope is aborted before bytes are sent.
- `file:`, `data:`, `javascript:`, and non-HTTP(S) schemes are refused for navigation.
- Metadata hosts and link-local/multicast/unspecified addresses are always refused, even
  when they fall inside a registered CIDR.
- Private RFC1918 space **inside an authorized target** is allowed (the policy engine
  already approved that target). Private space reached by a redirect outside the registered
  scope is aborted.
- Redirects are not special-cased: each hop is a new request and is re-checked.
- Response DOM is hashed (SHA-256) and discarded. Console text is capped and passed through
  the redaction filter. Nothing prints a cookie or authorization value.

## Actions

| Action | Tier | Parameters | Effect |
| --- | --- | --- | --- |
| `browser.navigate` | A | `url`, `wait_until`, `capture_network` | Loads the page in Chromium, records status/final URL/title/DOM hash/console, and optionally a redacted request summary. No interaction, no body retained. |
| `browser.authenticated` | A | `url` + credential ID | Replays the operator's registered session and records whether the page is authenticated. |
| `browser.dom_sinks` | A | `url` | Inventories dangerous DOM sinks (`innerHTML`, `eval`, `document.write`, `location`, `postMessage`, …) and script sources by name/count only — never code. |
| `browser.form_inventory` | A | `url` | Lists forms, actions, methods, and field names/types without submitting anything. |
| `browser.crawl` | A | `url`, `max_pages`, `max_depth`, `same_origin`, `exclude`, `capture_network` | Bounded GET-only crawl; each page is a separate `browser_render` fact. Max 50 pages / depth 3; every link is re-checked against scope and `exclude`. |
| `browser.xss_canary` | B | `url`, `param` | Injects a unique `GUARDSKI-XSS-<token>` title marker into one GET parameter and records reflection/execution. No data exfiltration, no server mutation. |
| `browser.xss_dom` | B | `url`, `param` | Tries the same title-only canary through the query string and the URL fragment, reporting reflection/execution for each. |

`browser.xss_canary` is Tier B: it needs an approved plan, a matching dry-run digest, and
the normal `approve-dry-run` gate. It is not a catalog action a model can fire directly.

The observation is stored as a `browser_render` asset fact: `status`, `final_url`, `title`,
`dom_sha256`, `dom_bytes`, and redacted `console`. The response body is never stored.

## Operator-driven session capture

Guardski never enters credentials, solves MFA/CAPTCHA, reads a browser profile, or exports
cookies from a target or a user's machine. The operator drives the login:

```sh
# 1. Guardski opens Chromium at the login page.
guardski --config engagement.toml session capture \
  --url https://app.acme.test/login \
  --scope app.acme.test \
  --output ~/engagements/acme/session.json

# 2. Log in yourself in the opened browser, complete MFA, then press Enter.
#    Guardski writes storage-state (cookies + localStorage origins) as a 0600 file.

# 3. Register a reference, never the value.
guardski --config engagement.toml credential add acme-low \
  --kind web_session --scope app.acme.test \
  --ref file:/Users/you/engagements/acme/session.json --actor you

# Or do 2 and 3 in one step:
guardski --config engagement.toml session capture \
  --url https://app.acme.test/login --scope app.acme.test \
  --output ~/engagements/acme/session.json \
  --credential acme-low --actor you
```

`session capture` refuses to overwrite an existing file and requires at least one explicit
`--scope`. `--allow-private` is required for an owned lab on RFC1918 space, mirroring
`session headers`/`session diff`.

The saved file is accepted by `session check`, `session headers`, and `session diff`, and by
`browser.authenticated`/`browser.xss_canary` through the credential reference.

## What this does not do

- No account creation, terms acceptance, MFA solving, or CAPTCHA solving.
- No reading a user's Chrome/Safari profile or a target's cookie jar.
- No localStorage/sessionStorage exfiltration; the captured `origins` block is replayed to
  the target, not printed or exported.
- No file downloads, clipboard access, or uploads.
- No mutation beyond the target's own handling of a GET request. XSS proof is a title
  change, not a payload that calls home or touches data.
- No arbitrary JavaScript supplied by a model. Guardski runs only the fixed extraction
  scripts in this module; a plan cannot inject code.
- A crawl can still trigger GET side effects the target implements (for example a logout
  link). Use `exclude` and keep `max_pages`/`max_depth` small.
- No browser-based vulnerability classes beyond the explicit catalog entries. "Arbitrary
  exploit scripts" are not a feature; new checks are code-reviewed catalog actions.

## Limitations

- Playwright must be installed; the rest of Guardski works without it.
- A determined client-side challenge can still block an automated render. Guardski reports
  what it observed rather than claiming coverage.
- DNS is resolved for scope checks, but the browser resolves independently; a hostile DNS
  server could rebind between check and request. Run authorized tests on a controlled
  resolver/egress policy.
- `browser.xss_canary` tests GET reflection only; POST/JSON/header injection and stored XSS
  need a separate, explicitly specified action.
- Screenshots are not enabled: they can capture secrets and are not needed for the
  hash-based evidence claim.
