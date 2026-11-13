# Tier-C chaining (opt-in)

Tier-C is Guardski's highest-risk capability and stays off by default. This document is the
concrete contract required before any chain runs: exact preconditions, scope, cleanup, and
failure modes. If a session cannot meet every precondition, it must not execute.

## What Tier-C is — and is not

Tier-C is **composition, not a new offensive primitive**. A chain sequences actions that
already exist in the closed Tier-A/B catalog across more than one asset. It cannot recurse,
widen scope, register a new action, spawn an unbounded scanner, or bypass the policy gate.

| Tier-C does | Tier-C does not |
| --- | --- |
| Prove reachability across an asset boundary with a scoped credential | Create persistence, accounts, cron jobs, or backdoors |
| Sequence read-only confirmation, TLS/auth checks, and bounded proofs | Exfiltrate data, encrypt, delete, or deny service |
| Record one authorization, result, and evidence trail per hop | Retry a failed hop with a wider scope |
| Require a human approval per action instance | Let the model or daemon approve itself |

Permitted hops are every catalog action with tier `A` or `B` **except** `recon.nmap_rescan`
and `recon.nuclei_targeted` (scanner subprocesses are not chain hops) and except
`chain.sequence` itself (no recursion). `MAX_HOPS` is 16.

## Preconditions (all must hold)

1. **Dual RoE approval.** The signed RoE has `max_tier = "C"` and at least two distinct
   approver signatures. `parse_roe` rejects a single-signature Tier-C RoE.
2. **Explicit action allowlist.** `chain.sequence` is in `allowed_actions` and not in
   `denied_actions`.
3. **Approved plan + dry run.** The plan is `approved`, unexpired, and its
   `dry_run_digest` matches the current step set (`execution_gate`).
4. **Per-instance operator approval.** `approve-action <token>` recorded an unexpired
   approval whose digest matches the step. Editing the step invalidates it
   (`approval_stale`).
5. **Open investigation.** An open investigation exists for the plan's scope.
6. **Live cited facts.** The step cites at least one `asset_fact` that exists and has not
   expired. A chain cannot be proposed from severity alone.
7. **Policy passes for every hop.** Scope, excludes, tier ceiling, time window, credential
   scope, intensity, and the hard-stop list are checked by `policy.authorize` for each hop,
   not just the chain.
8. **Kill switch clear.** A requested abort stops the chain before the next hop.

## Workflow

```sh
# 1. Generate a plan containing a chain.sequence step, then dry-run it.
guardski validate --plan <plan-id> --dry-run
# → each Tier-C step prints an approval_token and the exact approve-action command

# 2. Approve that one instance (after reading the dry-run output).
guardski approve-action <approval-token> --actor alice

# 3. Execute the approved chain.
guardski validate --plan <plan-id> --actor alice
```

`approve-action` accepts the same Ed25519 `--signature` as other approvals; when
`[rbac.roles] action_approver` is configured, the actor must be a listed signer.

## Execution semantics

- **One action row per hop.** Each hop is inserted in `actions` with its own authorization
  decision, targets, parameters, credential IDs, result, and facts. Failures are recorded,
  never dropped.
- **Stop on first failure.** A denied or failed hop aborts the chain (`chain_aborted`).
  There is no retry, no scope widening, and no jump to a later hop.
- **Cleanup is verified, not assumed.** A `prove.marker_write` hop registers its delete
  before the action returns; the executor runs the cleanup and escalates any failure as a
  critical `cleanup_failed` event, marks the plan `failed`, and applies the finding's
  `cleanup_failed` update.
- **Facts, not conclusions.** Hops record observations (`reachability`, `auth_result`,
  `sbom_component`, proof artifacts). Exploitability remains the deterministic finding
  update in the feedback loop.
- **Rate and concurrency ceilings apply.** `roe.max_intensity` /
  `roe.max_actions_per_minute` and the `[agent]` ceilings bound every hop.

## Failure modes

| Failure | Result |
| --- | --- |
| RoE not Tier-C or single-signed | `TierCError`, nothing recorded or executed |
| `chain.sequence` not allowed | `TierCError`, no hop runs |
| Missing/stale/expired instance approval | `TierCError`, no hop runs |
| No open investigation or no live fact | `TierCError`, no hop runs |
| Hop out of scope / excluded / tier too high | Hop denied by policy; chain aborted |
| Hop fails or monitor aborts | Chain aborted; remaining hops do not run |
| Marker cleanup fails | `cleanup_failed` (critical), plan `failed` |
| Kill switch requested | Chain stops before the next hop |

## Known limitations

- There is no pivot host. Guardski runs on one host and cannot route a hop through a
  compromised intermediate; a "lateral" chain is a sequence of independently authorized
  probes from the Guardski host.
- Hops are limited to the built-in catalog; there is no plugin/extension action.
- The chain's per-instance approval token is tied to the step content, not to individual
  hop credentials; rotating a credential does not invalidate the approval, but an expired
  credential is refused at execution.
- Scanner-backed discovery is deliberately excluded from chains; run those as normal
  `recon.*` tasks under a discovery-enabled RoE.
