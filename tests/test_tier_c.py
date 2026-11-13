from __future__ import annotations

import json

import pytest

from guardski.actions import CATALOG, CHAIN_HOP_ACTIONS, ActionRequest, tier_c
from guardski.actions.executor import HANDLERS, execute
from guardski.actions.prove import Prover
from guardski.actions.tier_b import CleanupRegistry
from guardski.actions.tier_c import TierCError
from guardski.plans import step_digest
from guardski.roe import RoE

NOW = 1_700_000_000.0
PLAN = "p1"


class FakeTransport:
    def __init__(self, reachable=True):
        self.reachable = reachable

    def reachability(self, addr, port):
        return {"tcp_connect": self.reachable, "latency_ms": 3.0}


def make_roe(**over):
    base = dict(
        id="r1",
        issued_at=NOW - 10,
        expires_at=NOW + 100_000,
        scope_allow=("10.0.0.0/24",),
        max_tier="C",
        allowed_actions=("chain.sequence", "confirm.reachability", "prove.marker_write"),
        approvals=({"actor": "alice"}, {"actor": "bob"}),
    )
    base.update(over)
    return RoE(**base)


def chain_step(hops=None):
    hops = hops or [
        {
            "action_id": "confirm.reachability",
            "targets": ["10.0.0.5"],
            "parameters": {"addr": "10.0.0.5", "port": 443},
        },
        {
            "action_id": "confirm.reachability",
            "targets": ["10.0.0.6"],
            "parameters": {"addr": "10.0.0.6", "port": 443},
        },
    ]
    return {
        "ordinal": 0,
        "proposed_action": "chain.sequence",
        "proposed_tier": "C",
        "targets": ["10.0.0.5", "10.0.0.6"],
        "fact_ids": ["fact-1"],
        "parameters": {"hops": hops},
        "expected_observation": "both hops reachable",
        "success_criteria": [{"kind": "tcp_open", "subject": "10.0.0.5", "expected": "true"}],
        "stop_condition": "first failed hop",
    }


def seed_plan(store, step, plan_id=PLAN, scope="all", status="approved", valid_until=None):
    data = {
        "narrative": "Chain.",
        "steps": [step],
        "citations": [],
        "hypotheses": [],
    }
    valid_until = NOW + 10_000 if valid_until is None else valid_until
    with store.db:
        store.db.execute(
            "INSERT INTO plans (id,created_at,scope,graph_digest,context_digest,"
            "config_digest,scan_digests_json,model_id,prompt_sha256,prompt_version,"
            "builder_version,bundle_json,prompt_json,data_json,raw_sha256,status,"
            "valid_until,approved_at,dry_run_at,dry_run_digest,dry_run_approved_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                plan_id,
                NOW,
                scope,
                "g",
                "c",
                "d",
                "[]",
                "m",
                "p",
                "1",
                "1",
                "{}",
                "{}",
                json.dumps(data),
                "x",
                status,
                valid_until,
                NOW,
                NOW,
                step_digest(data),
                NOW,
            ),
        )
        store.db.execute(
            "INSERT INTO investigations (id,created_at,updated_at,created_context_digest,"
            "scope,statement,statement_hash,cited_input_digest,disproof_json,"
            "finding_ids_json,asset_ids_json,plan_ids_json,status) "
            "VALUES ('inv-1',?,?,?,?,'Reach 10.0.0.6','h','c','[]','[]','[]','[]','open')",
            (NOW, NOW, "c", scope),
        )
        store.db.execute(
            "INSERT INTO asset_facts (id,asset_id,kind,subject,value_json,provenance_json,"
            "artifact_hash,observed_at,last_seen,expires_at,redacted) "
            "VALUES ('fact-1','asset:10.0.0.5','reachability','10.0.0.5:443/tcp',"
            "'{\"tcp_connect\": true}','{}','h',?,?,?,1)",
            (NOW, NOW, 9_999_999_999),
        )


def approve(store, step, actor="alice", ttl=24):
    token = tier_c.approval_token(PLAN, step)
    tier_c.approve_action(store, token, actor, ttl_hours=ttl, now=NOW)
    return token


def kinds(store):
    return [json.loads(event["payload"])["kind"] for event in store.audit_events()]


def test_chain_catalog_is_closed_and_excludes_recursion():
    assert CATALOG["chain.sequence"]["tier"] == "C"
    assert "chain.sequence" not in CHAIN_HOP_ACTIONS
    assert "recon.nmap_rescan" not in CHAIN_HOP_ACTIONS
    assert "prove.marker_write" in CHAIN_HOP_ACTIONS


def test_chain_runs_each_hop_as_its_own_action(config, store):
    step = chain_step()
    seed_plan(store, step)
    token = approve(store, step)

    result = tier_c.run_chain(
        store,
        config,
        make_roe(),
        PLAN,
        step,
        token,
        "alice",
        now=NOW,
        transport=FakeTransport(True),
    )

    assert result["status"] == "succeeded"
    assert len(result["hops"]) == 2
    rows = store.db.execute(
        "SELECT action_id, decision, status FROM actions ORDER BY requested_at"
    ).fetchall()
    assert len(rows) == 2
    assert {row["action_id"] for row in rows} == {"confirm.reachability"}
    assert all(row["decision"] == "ALLOW" for row in rows)
    assert kinds(store).count("chain_started") == 1
    assert kinds(store).count("chain_hop_completed") == 2
    assert kinds(store).count("chain_completed") == 1


def test_chain_requires_per_instance_approval(config, store):
    step = chain_step()
    seed_plan(store, step)
    token = tier_c.approval_token(PLAN, step)
    with pytest.raises(TierCError, match="tier_c_not_approved"):
        tier_c.run_chain(
            store,
            config,
            make_roe(),
            PLAN,
            step,
            token,
            "alice",
            now=NOW,
            transport=FakeTransport(),
        )


def test_chain_approval_is_invalidated_by_a_step_edit(config, store):
    step = chain_step()
    seed_plan(store, step)
    token = approve(store, step)
    step["parameters"]["hops"][0]["parameters"]["port"] = 8443
    with pytest.raises(TierCError, match="approval_stale"):
        tier_c.run_chain(
            store,
            config,
            make_roe(),
            PLAN,
            step,
            token,
            "alice",
            now=NOW,
            transport=FakeTransport(),
        )


def test_chain_rejects_a_hop_outside_the_closed_catalog(config, store):
    step = chain_step(
        hops=[{"action_id": "chain.sequence", "targets": ["10.0.0.5"], "parameters": {}}]
    )
    seed_plan(store, step)
    token = approve(store, step)
    with pytest.raises(TierCError, match="not a permitted chain hop"):
        tier_c.run_chain(
            store,
            config,
            make_roe(),
            PLAN,
            step,
            token,
            "alice",
            now=NOW,
            transport=FakeTransport(),
        )
    assert store.db.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0


def test_chain_requires_an_open_investigation_and_live_facts(config, store):
    step = chain_step()
    seed_plan(store, step)
    token = approve(store, step)
    with store.db:
        store.db.execute("UPDATE investigations SET status='refuted'")
    with pytest.raises(TierCError, match="open_investigation"):
        tier_c.run_chain(
            store,
            config,
            make_roe(),
            PLAN,
            step,
            token,
            "alice",
            now=NOW,
            transport=FakeTransport(),
        )

    with store.db:
        store.db.execute("UPDATE investigations SET status='open'")
        store.db.execute("UPDATE asset_facts SET expires_at=?", (NOW - 1,))
    with pytest.raises(TierCError, match="expired fact"):
        tier_c.run_chain(
            store,
            config,
            make_roe(),
            PLAN,
            step,
            token,
            "alice",
            now=NOW,
            transport=FakeTransport(),
        )


def test_chain_aborts_on_a_denied_hop(config, store):
    step = chain_step()
    seed_plan(store, step)
    token = approve(store, step)
    roe = make_roe(allowed_actions=("chain.sequence",))
    result = tier_c.run_chain(
        store, config, roe, PLAN, step, token, "alice", now=NOW, transport=FakeTransport()
    )
    assert result["status"] == "failed"
    assert result["reason"] == "denied"
    assert kinds(store).count("chain_aborted") == 1


def test_chain_requires_dual_roe_approval(config, store):
    step = chain_step()
    seed_plan(store, step)
    token = approve(store, step)
    single = make_roe(approvals=({"actor": "alice"},))
    with pytest.raises(TierCError, match="dual RoE approval"):
        tier_c.run_chain(
            store, config, single, PLAN, step, token, "alice", now=NOW, transport=FakeTransport()
        )


def test_chain_requires_the_dry_run_gate(config, store):
    step = chain_step()
    seed_plan(store, step)
    token = approve(store, step)
    with store.db:
        store.db.execute("UPDATE plans SET dry_run_approved_at=NULL")
    with pytest.raises(TierCError, match="dry_run"):
        tier_c.run_chain(
            store,
            config,
            make_roe(),
            PLAN,
            step,
            token,
            "alice",
            now=NOW,
            transport=FakeTransport(),
        )


def test_cli_validate_dry_run_approve_and_execute_a_chain(tmp_path, capsys):
    roe = tmp_path / "roe.toml"
    roe.write_text(
        """
[roe]
id = "r1"
issued_at = 1000000000
expires_at = 9999999999
scope_allow = ["10.0.0.0/24"]
max_tier = "C"
discovery = true
allowed_actions = ["chain.sequence", "recon.sbom_match"]
[[roe.approvals]]
actor = "alice"
[[roe.approvals]]
actor = "bob"
"""
    )
    (tmp_path / "source").mkdir()
    config_path = tmp_path / "guardski.toml"
    config_path.write_text(
        f"""
[agent]
state_dir = "state"
offline = true
max_tier = "C"
[roe]
path = "{roe}"
[[targets]]
id = "app"
kind = "filesystem"
value = "source"
owner = "engineering"
"""
    )
    from guardski.cli import main
    from guardski.config import load_config
    from guardski.store import Store

    config = load_config(config_path)
    store = Store(config.state_dir)
    step = {
        "ordinal": 0,
        "proposed_action": "chain.sequence",
        "proposed_tier": "C",
        "targets": ["10.0.0.5"],
        "fact_ids": ["fact-1"],
        "parameters": {
            "hops": [
                {
                    "action_id": "recon.sbom_match",
                    "targets": ["10.0.0.5"],
                    "asset_ids": ["asset:10.0.0.5"],
                    "parameters": {"package": "openssl", "version": "1.0"},
                }
            ]
        },
        "expected_observation": "component recorded",
        "success_criteria": [{"kind": "custom", "subject": "10.0.0.5", "expected": "component"}],
        "stop_condition": "hop failure",
    }
    seed_plan(store, step, valid_until=9_999_999_999)
    store.close()

    assert main(["--config", str(config_path), "validate", "--plan", PLAN, "--dry-run"]) == 0
    dry = json.loads(capsys.readouterr().out)
    token = dry["steps"][0]["approval_token"]

    assert main(["--config", str(config_path), "approve-action", token, "--actor", "alice"]) == 0
    approved = json.loads(capsys.readouterr().out)
    assert approved["status"] == "approved"

    assert main(["--config", str(config_path), "validate", "--plan", PLAN, "--actor", "alice"]) == 0
    executed = json.loads(capsys.readouterr().out)
    assert executed[0]["status"] == "succeeded", executed

    reopened = Store(config.state_dir)
    try:
        assert reopened.db.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 1
        assert (
            reopened.db.execute(
                "SELECT COUNT(*) FROM asset_facts WHERE kind='sbom_component'"
            ).fetchone()[0]
            == 1
        )
    finally:
        reopened.close()


def test_marker_cleanup_failure_is_reported_by_the_registry():
    class Response:
        def __init__(self, status):
            self.status = status

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(request, timeout=None):
        if request.method == "POST":
            return Response(201)
        return Response(500)

    import urllib.request

    original = urllib.request.urlopen
    urllib.request.urlopen = fake_urlopen
    try:
        request = ActionRequest(
            action_id="prove.marker_write",
            tier="B",
            targets=("https://10.0.0.5/marker",),
            parameters={"url": "https://10.0.0.5/marker"},
        )
        registry = CleanupRegistry()
        result = Prover().prove("prove.marker_write", request, registry=registry)
        assert result["status"] == "succeeded"
        failures = registry.run_all()
        assert failures and "delete marker" in failures[0]
    finally:
        urllib.request.urlopen = original


def test_executor_escalates_cleanup_failure(config, store, monkeypatch):
    from dataclasses import replace

    step = {
        "ordinal": 0,
        "proposed_action": "prove.marker_write",
        "proposed_tier": "B",
        "targets": ["10.0.0.5"],
        "parameters": {"url": "https://10.0.0.5/marker"},
        "expected_observation": "marker",
        "success_criteria": [{"kind": "http_status", "subject": "10.0.0.5", "expected": "201"}],
        "stop_condition": "cleanup",
    }
    seed_plan(store, step)

    def fake_prove(transport, request, secrets=None):
        from guardski.actions import ActionResult

        return ActionResult("failed", "cleanup_failed: marker delete returned 500")

    monkeypatch.setitem(HANDLERS, "prove.marker_write", fake_prove)
    request = ActionRequest(
        action_id="prove.marker_write",
        tier="B",
        targets=("10.0.0.5",),
        parameters={"url": "https://10.0.0.5/marker"},
        plan_id=PLAN,
        step_ordinal=0,
    )
    config_b = replace(config, agent=replace(config.agent, max_tier="B"))
    result = execute(store, config_b, make_roe(), request, now=NOW)
    assert result["status"] == "failed"
    assert kinds(store).count("cleanup_failed") == 1
    plan = store.db.execute("SELECT status FROM plans WHERE id=?", (PLAN,)).fetchone()
    assert plan["status"] == "failed"
