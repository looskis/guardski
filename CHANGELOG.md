# Changelog

All notable changes to Guardski are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[semantic versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Bounded exploit modules.** `web.sqli_error` and `web.sqli_boolean` prove SQL injection
  via fixed error signatures and a stable 1=1/1=2 response difference; `web.open_redirect`
  inspects only a non-resolving canary `Location`; `web.xss_reflect` reports raw/encoded
  reflection. Payloads are code constants, redirects are not followed, responses are capped
  and hashed, and only verdicts/hashes are stored as `web_probe` facts. Tier-B proofs set
  the finding's `exploited_confirmed_at` and join the verified evidence bundle. See
  `docs/exploits.md` and `lab/vulnerable_app.py`.
- **Scoped browser testing (opt-in).** `browser.navigate`, `browser.authenticated`,
  `browser.dom_sinks`, `browser.form_inventory`, and `browser.crawl` render and inventory
  Chromium pages with an operator-captured session; `browser.xss_canary` and
  `browser.xss_dom` prove reflected/DOM XSS with a title-only canary under the Tier-B
  dry-run gate. Every request is scope-checked, out-of-scope and metadata destinations are
  aborted, DOM is hashed and discarded, and console output is redacted. `session capture`
  launches a browser for a manual operator login (MFA included) and saves `storage_state`
  as a `0600` file; Guardski never enters credentials, solves MFA, reads a browser profile,
  or exports real cookies. Playwright is an optional `browser` extra. See `docs/browser.md`.
- **Tier-C chaining (opt-in).** `chain.sequence` composes the existing Tier-A/B catalog
  across assets: dual-signed RoE (`max_tier = "C"`), a plan-level dry run, one
  `approve-action` per instance, an open investigation, and live cited facts. Each hop is a
  separately authorized `actions` row; the first denied/failed hop aborts the chain, and a
  failed cleanup is a critical event that marks the plan failed. Chains cannot recurse,
  widen scope, or use scanner subprocesses. See `docs/tier-c.md`.
- `guardski approve-action <token>` records per-instance Tier-C approval (schema v8
  `action_approvals`); `validate --dry-run` prints the token for every chain step.
- `guardski exposure`: authorization-aware external surface triage for third-party
  company lists. It imports text/JSON/JSONL/CSV manifests, enriches slugs and former
  names from the public yc-oss dataset, performs read-only public probes, discovers
  `security.txt`/VDP/bounty channels, records human-reviewed authorizations with an
  evidence URL and expiry, emits unsigned RoE/config drafts, and renders TLP:CLEAR
  disclosure reports with JSON sidecars, `outreach.csv`, and a portfolio summary.
  See `docs/exposure.md`.
- Passive checks cover TLS validity/expiry, HTTPS enforcement, HSTS/CSP/XCTO/Referrer-Policy,
  session-cookie flags, mixed active content, banner disclosure, and boundary-checked
  secret-pattern matches. Private/loopback/link-local destinations are rejected, redirects
  are capped, response size is bounded, and parked/unreachable/inactive companies are
  excluded from outreach reports by default.
- `guardski exposure github` discovers public GitHub owners/repos from probed homepages,
  verifies them with the GitHub API, attributes ownership (repo homepage, owner website or
  email, normalized name), and maps active findings to repository-fixable rules. It
  distinguishes high-confidence website repos from candidate repos and never counts
  archived, disabled, private, or forked repositories.
- `guardski session` supports operator-captured authenticated sessions by file reference
  (JSON, Playwright storage-state cookies, Netscape cookie jar, or raw headers). Cookies
  are filtered by domain/path/`Secure`/expiry, every URL must match the registered scope,
  metadata and private destinations are blocked unless explicitly allowed for an owned
  lab, and `session diff` compares a low- and high-privilege session with GET-only
  requests, retaining status/length/hash rather than response bodies. Guardski never
  creates accounts, accepts terms, or automates login. See `docs/sessions.md`.

### Fixed

- The execution monitor is now fed a signal from every action result, so latency, error
  rate, target unavailability, and oversized responses actually abort. An abort writes
  `monitor_anomaly`, discards the action's facts, and counts as a failed action — never as
  refutation credit. A first-ever unreachable probe establishes a baseline instead of
  being reported as distress.
- `guardski validate --plan <id> --dry-run` now records the `dry_run_digest` for Tier-B
  plans, and the execution gate requires that digest to match the current step set.
  Editing a step invalidates the prior dry-run approval instead of silently reusing it.
- The OpenAI-compatible provider forwards the real JSON schema (or GBNF grammar) in the
  request body, sends an API key from `GUARDSKI_MODEL_API_KEY`/`OPENAI_API_KEY` when
  present, and rejects an over-budget prompt before making the call.
- `guardski model-probe` now queries the runtime's model list, reports reachability and
  whether the configured model is available, and exits non-zero when the endpoint cannot
  be reached, instead of echoing configured values.
- Scope enforcement now validates hostname and URL targets against `scope_allow` and
  `scope_exclude` (exact host or subdomain, never a suffix-confusion match) and applies
  the same rules to credential scope. Previously only IP-literal targets were checked,
  so a hostname target bypassed RoE scope entirely. Asset-local actions still accept
  non-network asset identifiers.

### Security

- Secret-pattern matches now require standalone token boundaries, so base64/WASM blobs
  no longer produce false exposed-credential findings. Values are truncated in retained
  records and are never validated against a live service.

## [0.1.1] - 2026-10-18

### Added

- `guardski init` writes a commented starter configuration with one filesystem target,
  a daily schedule, and examples for rootfs and network targets.
- The Homebrew formula now installs Trivy, Nuclei, and Nmap, so a fresh install can run
  `check` and `scan` without extra setup.
- Formula caveats cover the config step, privilege requirements, and the optional local
  model endpoint.
- CI installs the formula on Linux from the working tree, runs the CLI, `guardski init`,
  `check`, and `brew test`.

### Changed

- Widened the optional `cryptography` constraint to `>=42`; the code works with current
  releases, including the one Homebrew ships.

## [0.1.0] - 2026-10-18

First public release: the deterministic scanning and evidence baseline plus the
governed agentic layer described in `docs/spec.md`.

### Added

- **Deterministic scanning** through Trivy (filesystem, rootfs, image, archive, SBOM),
  Nuclei (approved web templates), and Nmap (TCP service inventory), with typed
  findings, deduplication, and per-run artifacts.
- **Evidence and audit trail**: content-addressed artifacts, hash-chained audit events,
  signed evidence bundles, backup/restore, retention policies, and an `verify-audit`
  command.
- **Target graph and facts**: assets, services, findings, and evidence-backed facts
  (`host_observation`, `service_binding`, `banner`, `sbom_component`, `network_path`),
  with per-target coverage and blind-spot reporting.
- **Governed agent loop**: scoped context, model-agnostic plan generation (OpenAI-compatible
  endpoint or deterministic stub), evidence-based plan revalidation, plan dedup, and
  RBAC-checked approvals.
- **Rules of engagement and policy**: signed RoE, scope and intensity limits, tier
  ceilings, rate limiting, kill switch, and an execution gate that refuses unapproved
  plans.
- **Tiered actions**: read-only recon and confirmation (Tier A), gated validation and
  built-in proofs (Tier B: SSRF canary, hashed read, marker write, single credential
  check), and explicitly refused destructive categories (Tier C).
- **Credentialed inventory (Linux/SSH)**: fixed read-only `dpkg`/`rpm` and `ss`/`netstat`
  commands, producing `sbom_component` and `service_binding` facts. Secrets are resolved
  from `safeski:`/`env:`/`file:` references at execution time and never stored.
- **Network discovery**: opt-in host discovery, UDP scanning, OS detection, and
  `-Pn` over-report filtering so only hosts with observed services become assets.
- **Topology measurement**: `guardski topology trace` records traceroute paths and emits
  observed `path_via` and `same_segment` edges.
- **SBOM export**: CycloneDX 1.5 generated from observed components.
- **Agent eval harness**: `guardski eval` with deterministic KEV-prioritization,
  illegal-action, coverage-honesty, and plan-dedup scenarios.
- **Compliance reporting**, metrics, notifications (log/webhook/syslog), offline
  CMDB/identity ingestion, and an isolated lab under `lab/`.
- **Packaging**: Homebrew formula published through `looskis/tap`, signed release
  artifacts, and a tag-driven release workflow.

### Known gaps

- WinRM/Windows inventory and authenticated application/business-logic testing are not
  implemented.
- Topology is a measurement heuristic, not a firewall or segmentation audit.
- The SBOM is an inventory export from observed packages, not dependency resolution.
- The UI is deferred; everything is CLI-driven.
- Live cloud/identity/CMDB connectors and multi-host fleet aggregation are out of scope
  for this release.
