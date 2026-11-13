# External surface triage and disclosure routing

Guardski's scanner targets are for infrastructure you operate. This workflow covers the
opposite edge of the same problem: a public list of third-party companies, where the only
lawful starting point is **public, read-only observation** and **their published disclosure
channel**.

It is deliberately not a mass scanner. It performs a small, fixed set of read-only
requests per host (the homepage with up to four redirects, two `security.txt` locations,
and a TLS handshake) and records what a browser would already see. It does not submit
payloads, enumerate paths, guess credentials, validate a suspected secret, or bypass
authentication.

## Authorization states

| State | Meaning | What Guardski may do |
| --- | --- | --- |
| `none` | No contact or policy found | Passive observation only; report prepared for outreach |
| `contact_only` | A security contact or disclosure page is linked | Passive observation; send the report to that channel |
| `vdp_listed` | `security.txt`/homepage links to a VDP or bounty platform | Passive observation; a human must read the program scope before any active test |
| `authorized` | Reserved for a human-recorded authorization with evidence and an expiry | Existing RoE-gated `web`/`network` scanning only |

`vdp_listed` is **not** authorization. Program terms vary: many prohibit automated
scanning, exclude certain assets, or require a specific testing window. A human reviews the
policy, records the decision, and signs the Rules of Engagement before Guardski's active
engine is pointed at the target.

RoE `scope_allow` and `scope_exclude` accept hostnames, subdomains, URLs, IPs, and CIDRs.
A hostname target matches only itself or a true subdomain (never a suffix-confusion match
such as `example.com.evil.test`), and credential scope uses the same rules.

## Workflow

```sh
# 1. Import a list of companies. Text, JSON, JSONL, and CSV are accepted.
guardski exposure import companies.txt --db .guardski/exposure.db

# Optionally enrich slugs and former names from the public yc-oss dataset.
guardski exposure import companies.txt \
  --yc-data /path/to/yc-oss-all.json --db .guardski/exposure.db

# 2. Probe unprobed companies, politely. Resumable; --limit/--offset select a slice.
guardski exposure probe --db .guardski/exposure.db \
  --limit 250 --concurrency 6 --rate-limit 4

# Optional filters: --authorization, --status, --slug, --retry-errors.
guardski exposure probe --db .guardski/exposure.db \
  --status Active --limit 250 --timeout 10

# 3. Review coverage, published channels, and observations.
guardski exposure status --db .guardski/exposure.db
guardski exposure channels --db .guardski/exposure.db --format csv
guardski exposure findings --db .guardski/exposure.db --min-severity HIGH

# 4. Render disclosure-ready reports and an index.
guardski exposure report --db .guardski/exposure.db \
  --min-severity HIGH --output runs/reports

# 5. Record a human-reviewed authorization before active testing (optional).
#    Read the program scope first; --confirm is an explicit acknowledgement.
guardski exposure authorize --db .guardski/exposure.db \
  --slug example --evidence https://example.com/security/policy \
  --reviewed-by alice --expires 2027-01-31T00:00:00Z \
  --scope example.com --confirm \
  --notes "Read-only testing allowed; excludes app.example.com"

guardski exposure authorized --db .guardski/exposure.db

# 6. Emit unsigned RoE/config drafts. authorized/ has scope; candidates/ is not
#    authorization. Review and sign the RoE before scanning.
guardski exposure roe-draft --db .guardski/exposure.db --output runs/roe-drafts

# 7. Discover public GitHub repos for PR-based remediation (optional).
guardski exposure github --db .guardski/exposure.db \
  --status Active --limit 500 --output runs/reports/github

# Re-verify metadata without re-fetching homepages.
guardski exposure github --db .guardski/exposure.db --only-verify --refresh
```

## PR-based remediation

`exposure github` extracts GitHub links from already-probed homepages, verifies each
owner/repo with the GitHub API (using `gh` authentication when available), and attributes
ownership by repo homepage, owner website/email, or normalized name. It only counts a
repository as PR-able when it is public, not archived, not disabled, and not a fork.

It then looks for website-surface markers (`netlify.toml`, `vercel.json`, `_headers`,
`next.config.*`, `middleware.*`, `public/`, `index.html`, IaC) and maps active findings to
rules that can be fixed in a repository. Reports distinguish:

- **High-confidence website repos:** repository name/description identifies a website or
  marketing site.
- **Candidate repos:** deploy/site configuration exists, but a human must confirm the
  repository controls the observed production surface.

TLS/DNS findings are excluded from PR counts: they are normally fixed in infrastructure
or at the edge, not in a public repository. A repository match also does not guarantee the
maintainers accept the change; review `CONTRIBUTING.md`, the license, and the program's
rules first.

Reports are TLP:CLEAR Markdown with a JSON sidecar. Each report states the exact method,
the observed evidence, remediation, a read-only reproduction command, the published
channel, and a 90/180-day coordinated-disclosure request. Values matching secret patterns
are truncated in the retained record and never validated.

## Findings

| Rule | Default severity | Notes |
| --- | --- | --- |
| `tls_invalid_certificate` | HIGH | Hostname mismatch, untrusted chain, or expired trust |
| `tls_certificate_expired` | HIGH | `notAfter` in the past |
| `tls_certificate_expiring` | MEDIUM | 21 days or less remaining |
| `https_not_enforced` | MEDIUM | Homepage answers over plaintext HTTP |
| `cookie_missing_secure` / `cookie_missing_httponly` | MEDIUM | Session-like cookie names only |
| `mixed_content` | MEDIUM | Active resources loaded over HTTP from an HTTPS page |
| `potential_secret_exposure` | INFO–CRITICAL | Pattern match only; unvalidated and redacted |
| `hsts_missing` | MEDIUM | HTTPS response without HSTS |
| `csp_missing`, `xcto_missing`, `referrer_policy_missing` | LOW | Baseline browser hardening |
| `server_version_disclosure`, `x_powered_by_disclosure` | LOW | Banner hygiene |
| `security_txt_missing`, `security_txt_expired` | INFO | Disclosure routing, not a vulnerability |
| `parked_or_expired_domain` | INFO | Suppresses outreach for dead/parked hosts |

## Quality gates

- Hostnames are resolved and private, loopback, link-local, reserved, multicast, and
  unspecified addresses are rejected before any request (SSRF guard).
- Redirects are capped at four and every hop is re-checked.
- Response bodies are capped at 1 MiB; the tool sends no cookies or credentials.
- The default rate is three requests per second globally and one per host per second.
- Companies whose latest probe is parked, unreachable, or inactive are excluded from
  outreach reports unless `--include-nonlive` / `--include-inactive` is passed.
- The report index never claims that a clean result is complete coverage.

## Limitations

- Header, cookie, and mixed-content checks are heuristics, not an application assessment.
- There is no JavaScript execution, authenticated testing, path enumeration, subdomain
  enumeration, or business-logic review.
- The registrable-domain logic is deliberately simple; cross-site redirects are bounded by
  the SSRF guard but not by a Public Suffix List.
- Secret matches are unvalidated and must be confirmed by the owner. Never test a
  suspected credential against a live service without authorization.
- A `vdp_listed` record means a machine-readable channel exists, not that testing is in
  scope.
- This workflow is not a bug bounty automation tool. Sending a report does not create an
  authorization, a contract, or safe harbor.
