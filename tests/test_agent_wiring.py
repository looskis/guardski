from __future__ import annotations

import json

from guardski.actions import ActionRequest
from guardski.actions.executor import execute
from guardski.actions.monitor import ExecutionMonitor
from guardski.actions.prove import Prover
from guardski.cli import main
from guardski.plans import execution_gate, mark_dry_run, step_digest
from guardski.roe import RoE
from guardski.scanners import Finding

NOW = 1_700_000_000.0


class FakeTransport:
    def __init__(self, reachable=True):
        self.reachable = reachable

    def reachability(self, addr, port):
        return {"tcp_connect": self.reachable, "latency_ms": 3.0}

    def banner(self, addr, port):
        return {"raw": "SSH-2.0", "bytes": 8}


def make_roe(**over):
    base = dict(
        id="r1",
        issued_at=NOW - 10,
        expires_at=NOW + 10_000,
        scope_allow=("10.0.0.0/24",),
        max_tier="B",
        allowed_actions=("confirm.reachability", "prove.marker_write"),
    )
    base.update(over)
    return RoE(**base)


def seed_finding(store, config):
    target = config.targets[0]
    store.start("r1", target, config)
    store.finish(
        "r1", target, config, [Finding("CVE-1", "vulnerability", "HIGH", "b", "svc")], {}, "", None
    )
    return store.list_findings()[0]["id"]


def _request(fid):
    return ActionRequest(
        action_id="confirm.reachability",
        tier="A",
        targets=("10.0.0.5",),
        asset_ids=("asset:10.0.0.5",),
        parameters={"addr": "10.0.0.5", "port": 443},
        finding_ids=(fid,),
    )


def _anomalies(store):
    kinds = []
    for event in store.audit_events():
        payload = json.loads(event["payload"])
        if payload["kind"] == "monitor_anomaly":
            kinds.append(payload["details"])
    return kinds


def test_monitor_aborts_when_a_known_reachable_target_goes_dark(config, store):
    fid = seed_finding(store, config)
    first = execute(
        store, config, make_roe(), _request(fid), transport=FakeTransport(True), now=NOW
    )
    assert first["finding_outcome"] == "confirmed"

    # The same target now refuses the connection: distress, not a refutation (§5.7).
    second = execute(
        store, config, make_roe(), _request(fid), transport=FakeTransport(False), now=NOW + 1
    )
    assert second["status"] == "failed"
    assert second["detail"].startswith("monitor_anomaly")
    row = store.db.execute("SELECT false_positive_count, failure_count FROM findings").fetchone()
    assert row["false_positive_count"] == 0
    assert row["failure_count"] == 1
    anomalies = _anomalies(store)
    assert len(anomalies) == 1
    assert anomalies[0]["signal_kind"] == "unavailable"
    assert anomalies[0]["aborted"] is True


def test_first_unreachable_probe_still_refutes(config, store):
    fid = seed_finding(store, config)
    result = execute(
        store, config, make_roe(), _request(fid), transport=FakeTransport(False), now=NOW
    )
    assert result["finding_outcome"] == "refuted"
    assert _anomalies(store) == []


def test_injected_monitor_abort_is_recorded_as_failure(config, store):
    from dataclasses import replace

    fid = seed_finding(store, config)
    monitor = ExecutionMonitor(replace(config.monitor, anomaly_max_response_bytes=1), config.agent)
    request = ActionRequest(
        action_id="confirm.banner",
        tier="A",
        targets=("10.0.0.5",),
        asset_ids=("asset:10.0.0.5",),
        parameters={"addr": "10.0.0.5", "port": 443},
        finding_ids=(fid,),
    )
    result = execute(
        store,
        config,
        make_roe(allowed_actions=("confirm.reachability", "confirm.banner")),
        request,
        transport=FakeTransport(True),
        now=NOW,
        monitor=monitor,
    )
    assert result["status"] == "failed"
    assert monitor.should_abort()
    assert monitor.abort_reason() == "response_size"
    assert store.db.execute("SELECT COUNT(*) FROM asset_facts").fetchone()[0] == 0
    assert _anomalies(store)[0]["signal_kind"] == "response_size"


def test_step_digest_invalidates_a_stale_dry_run(config, store):
    data = {
        "narrative": "x",
        "steps": [{"proposed_tier": "B", "proposed_action": "prove.marker_write", "targets": []}],
        "citations": [],
        "hypotheses": [],
    }
    with store.db:
        store.db.execute(
            "INSERT INTO plans (id,created_at,scope,graph_digest,context_digest,config_digest,"
            "scan_digests_json,model_id,prompt_sha256,prompt_version,builder_version,bundle_json,"
            "prompt_json,data_json,raw_sha256,status,valid_until,approved_at) VALUES "
            "('p1',0,'s','g','c','d','[]','m','p','1','1','{}','{}',?,'x','approved',9999999999,0)",
            (json.dumps(data),),
        )
    assert execution_gate(store, "p1", now=1) == (False, "dry_run")

    mark_dry_run(store, "p1", step_digest(data), now=1)
    with store.db:
        store.db.execute(
            "UPDATE plans SET dry_run_approved_by='alice', dry_run_approved_at=1 WHERE id='p1'"
        )
    assert execution_gate(store, "p1", now=1) == (True, None)

    # Editing the step set invalidates the approval that covered the old set (§6).
    data["steps"][0]["parameters"] = {"url": "https://example.test/marker"}
    with store.db:
        store.db.execute("UPDATE plans SET data_json=? WHERE id='p1'", (json.dumps(data),))
    assert execution_gate(store, "p1", now=1) == (False, "dry_run_stale")


def test_prover_simulate_touches_nothing():
    request = ActionRequest(
        action_id="prove.ssrf_canary",
        tier="B",
        targets=("https://app.example.test/fetch",),
        parameters={"url": "https://app.example.test/fetch", "param": "url"},
    )
    simulated = Prover().simulate(request)
    assert simulated["action_id"] == "prove.ssrf_canary"
    assert simulated["network"] is True
    assert simulated["parameter_keys"] == ["param", "url"]


def test_cli_validate_dry_run_records_tier_b_digest(tmp_path, capsys):
    roe = tmp_path / "roe.toml"
    roe.write_text(
        f"""
[roe]
id = "r1"
issued_at = {NOW - 10}
expires_at = {NOW + 100000}
scope_allow = ["10.0.0.0/24"]
max_tier = "B"
allowed_actions = ["prove.marker_write"]
"""
    )
    (tmp_path / "source").mkdir()
    config_path = tmp_path / "guardski.toml"
    config_path.write_text(
        f"""
[agent]
state_dir = "state"
offline = true
max_tier = "B"
[roe]
path = "{roe}"
[[targets]]
id = "app"
kind = "filesystem"
value = "source"
owner = "engineering"
"""
    )
    from guardski.config import load_config
    from guardski.store import Store

    config = load_config(config_path)
    store = Store(config.state_dir)
    data = {
        "narrative": "x",
        "steps": [
            {
                "ordinal": 0,
                "proposed_tier": "B",
                "proposed_action": "prove.marker_write",
                "targets": ["10.0.0.5"],
                "parameters": {"url": "https://10.0.0.5/marker"},
            }
        ],
        "citations": [],
        "hypotheses": [],
    }
    with store.db:
        store.db.execute(
            "INSERT INTO plans (id,created_at,scope,graph_digest,context_digest,config_digest,"
            "scan_digests_json,model_id,prompt_sha256,prompt_version,builder_version,bundle_json,"
            "prompt_json,data_json,raw_sha256,status) VALUES "
            "('p1',0,'s','g','c','d','[]','m','p','1','1','{}','{}',?,'x','generated')",
            (json.dumps(data),),
        )
    store.close()

    assert main(["--config", str(config_path), "validate", "--plan", "p1", "--dry-run"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["dry_run_digest"] == step_digest(data)
    assert output["steps"][0]["simulation"]["action_id"] == "prove.marker_write"

    reopened = Store(config.state_dir)
    try:
        row = reopened.db.execute("SELECT dry_run_digest FROM plans WHERE id='p1'").fetchone()
        assert row["dry_run_digest"] == step_digest(data)
    finally:
        reopened.close()
