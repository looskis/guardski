from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass

from .. import notify as notify_mod
from .. import plans as plans_mod
from .. import rbac
from . import CATALOG, CHAIN_HOP_ACTIONS, ActionRequest
from . import executor as executor_mod

# SPEC §9: Tier-C is opt-in lateral movement and multi-step chaining. Guardski does not
# add a new offensive primitive here — it composes the closed Tier-A/B catalog across
# assets, with dual RoE approval, per-instance operator approval, mandatory cleanup, and
# one recorded action per hop. A chain cannot recurse, widen scope, or spawn an unbounded
# scanner process.
CHAIN_ACTION = "chain.sequence"
MAX_HOPS = 16


class TierCError(ValueError):
    pass


@dataclass
class ChainHop:
    action_id: str
    target: str
    result: str = ""
    action_row: str = ""


def _canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def approval_digest(step: dict) -> str:
    """Hash the instance the operator approves: action, targets, parameters, credentials."""
    payload = {
        "action": step.get("proposed_action", CHAIN_ACTION),
        "tier": step.get("proposed_tier", "C"),
        "targets": sorted(step.get("targets", [])),
        "parameters": step.get("parameters", {}),
        "requires_credentials": sorted(step.get("requires_credentials", [])),
    }
    return hashlib.sha256(_canonical(payload).encode()).hexdigest()


def approval_token(plan_id: str, step: dict) -> str:
    ordinal = step.get("ordinal", 0)
    return hashlib.sha256(f"{plan_id}|{ordinal}|{approval_digest(step)}".encode()).hexdigest()


def _plan_steps(store):
    rows = store.db.execute(
        "SELECT id, data_json FROM plans WHERE status NOT IN ('superseded','rejected')"
    ).fetchall()
    for row in rows:
        for step in json.loads(row["data_json"]).get("steps", []):
            if step.get("proposed_action") == CHAIN_ACTION:
                yield row["id"], step


def find_step(store, token: str):
    for plan_id, step in _plan_steps(store):
        if approval_token(plan_id, step) == token:
            return plan_id, step
    raise TierCError("no Tier-C step matches this approval token")


def approve_action(
    store,
    token,
    actor,
    ttl_hours=24,
    now=None,
    config=None,
    signature=None,
):
    """Record per-instance approval for one Tier-C step (SPEC §9)."""
    now = time.time() if now is None else now
    if not actor or not actor.strip():
        raise TierCError("approving a Tier-C action requires an actor")
    plan_id, step = find_step(store, token)
    digest = approval_digest(step)
    rbac.require(
        config,
        "action_approver",
        actor,
        rbac.message(
            "action_approve",
            plan_id=plan_id,
            step_ordinal=step.get("ordinal", 0),
            digest=digest,
        ),
        signature,
    )
    with store.db:
        store.db.execute(
            """INSERT OR REPLACE INTO action_approvals
            (token, plan_id, step_ordinal, action_id, digest, approved_by, approved_at,
             expires_at, revoked) VALUES (?,?,?,?,?,?,?,?,0)""",
            (
                token,
                plan_id,
                step.get("ordinal", 0),
                step.get("proposed_action", CHAIN_ACTION),
                digest,
                actor,
                now,
                now + ttl_hours * 3600,
            ),
        )
        store.event(
            "action_approved",
            {
                "plan_id": plan_id,
                "step_ordinal": step.get("ordinal", 0),
                "action_id": step.get("proposed_action", CHAIN_ACTION),
                "actor": actor,
                "digest": digest,
            },
            actor,
        )
    return {
        "plan_id": plan_id,
        "step_ordinal": step.get("ordinal", 0),
        "approval_token": token,
        "digest": digest,
        "status": "approved",
    }


def _check_approval(store, plan_id, step, token, now):
    row = store.db.execute(
        "SELECT * FROM action_approvals WHERE token=? AND revoked=0", (token,)
    ).fetchone()
    if row is None:
        raise TierCError("tier_c_not_approved")
    if row["plan_id"] != plan_id or row["step_ordinal"] != step.get("ordinal", 0):
        raise TierCError("approval_mismatch")
    if row["digest"] != approval_digest(step):
        raise TierCError("approval_stale")
    if row["expires_at"] is not None and now > row["expires_at"]:
        raise TierCError("approval_expired")
    return row


def _check_evidence(store, plan_id, step, now):
    """A chain must cite an open investigation and live facts, not severity (§9)."""
    plan = store.db.execute("SELECT scope FROM plans WHERE id=?", (plan_id,)).fetchone()
    if plan is None:
        raise TierCError("unknown plan")
    investigation = store.db.execute(
        "SELECT id FROM investigations WHERE status='open' AND scope=? LIMIT 1",
        (plan["scope"],),
    ).fetchone()
    if investigation is None:
        raise TierCError("tier_c_requires_open_investigation")
    facts = step.get("fact_ids", [])
    if not facts:
        raise TierCError("tier_c_requires_cited_facts")
    for fact_id in facts:
        row = store.db.execute(
            "SELECT expires_at FROM asset_facts WHERE id=?", (fact_id,)
        ).fetchone()
        if row is None:
            raise TierCError(f"unknown fact: {fact_id}")
        if row["expires_at"] is not None and row["expires_at"] <= now:
            raise TierCError(f"expired fact: {fact_id}")


def _hops(step):
    hops = (step.get("parameters") or {}).get("hops")
    if not isinstance(hops, list) or not hops:
        raise TierCError("chain requires at least one hop")
    if len(hops) > MAX_HOPS:
        raise TierCError(f"chain exceeds {MAX_HOPS} hops")
    declared = set(step.get("requires_credentials", []))
    for hop in hops:
        action_id = hop.get("action_id", "")
        if action_id not in CHAIN_HOP_ACTIONS:
            raise TierCError(f"action is not a permitted chain hop: {action_id}")
        undeclared = set(hop.get("credential_ids", [])) - declared
        if undeclared:
            raise TierCError(
                "hop uses credentials not declared by the step: " + ", ".join(sorted(undeclared))
            )
    return hops


def run_chain(
    store,
    config,
    roe,
    plan_id,
    step,
    token,
    actor,
    now=None,
    transport=None,
    credentials=None,
    budget=None,
):
    """Execute one approved Tier-C chain, recording each hop as its own action."""
    now = time.time() if now is None else now
    if roe.max_tier != "C" or len(roe.approvals) < 2:
        raise TierCError("Tier-C requires dual RoE approval")
    if CHAIN_ACTION not in roe.allowed_actions:
        raise TierCError(f"{CHAIN_ACTION} is not allowed by the RoE")
    if not actor or not actor.strip():
        raise TierCError("Tier-C execution requires an approving actor")
    if CHAIN_ACTION in roe.denied_actions:
        raise TierCError("Tier-C is denied by the RoE")

    plan_ok, check = plans_mod.execution_gate(store, plan_id, now)
    if not plan_ok:
        raise TierCError(f"plan gate failed: {check}")
    _check_approval(store, plan_id, step, token, now)
    _check_evidence(store, plan_id, step, now)
    hops = _hops(step)
    if store.abort_requested() is not None:
        raise TierCError("kill_switch")

    ordinal = step.get("ordinal", 0)
    store.event(
        "chain_started",
        {"plan_id": plan_id, "step_ordinal": ordinal, "hops": len(hops)},
        actor,
    )

    results = []
    for index, hop in enumerate(hops):
        if store.abort_requested() is not None:
            store.event("chain_aborted", {"plan_id": plan_id, "reason": "kill_switch"}, actor)
            return {"status": "aborted", "reason": "kill_switch", "hops": results}
        action_id = hop["action_id"]
        request = ActionRequest(
            action_id=action_id,
            tier=CATALOG[action_id]["tier"],
            targets=tuple(hop.get("targets", ())),
            asset_ids=tuple(hop.get("asset_ids", ())),
            parameters=hop.get("parameters", {}),
            credential_ids=tuple(hop.get("credential_ids", ())),
            finding_ids=tuple(step.get("finding_ids", ())),
            plan_id=plan_id,
            step_ordinal=ordinal,
        )
        outcome = executor_mod.execute(
            store,
            config,
            roe,
            request,
            transport=transport,
            credentials=credentials,
            now=now,
            budget=budget,
        )
        results.append(outcome)
        store.event(
            "chain_hop_completed",
            {
                "action_id": action_id,
                "status": outcome.get("status", ""),
                "hop_ordinal": index,
            },
            actor,
        )
        if outcome.get("status") != "succeeded":
            store.event(
                "chain_aborted",
                {"plan_id": plan_id, "reason": outcome.get("status", "failed")},
                actor,
            )
            return {
                "status": "failed",
                "reason": outcome.get("status", "failed"),
                "hop_ordinal": index,
                "hops": results,
            }

    store.event(
        "chain_completed",
        {"plan_id": plan_id, "step_ordinal": ordinal, "hops": len(hops)},
        actor,
    )
    notify_mod.emit(
        store,
        config,
        "chain_completed",
        "info",
        f"Tier-C chain {plan_id}:{ordinal} completed {len(hops)} hops",
        {"plan_id": plan_id, "step_ordinal": ordinal},
        actor,
        now=now,
    )
    return {"status": "succeeded", "hops": results}
