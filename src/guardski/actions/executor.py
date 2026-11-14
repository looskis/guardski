from __future__ import annotations

import hashlib
import json
import time
import uuid

from .. import credentials as credentials_mod
from .. import facts as facts_mod
from .. import ids
from .. import notify as notify_mod
from ..policy import authorize
from ..providers import _schema
from . import CATALOG, ActionResult, tier_a
from .limiter import ConcurrencyLimiter
from .monitor import ExecutionMonitor, Signal

_LIMITERS = {}


def _limiter(config):
    key = (config.agent.max_concurrency, config.agent.max_actions_per_minute)
    if key not in _LIMITERS:
        _LIMITERS[key] = ConcurrencyLimiter(*key)
    return _LIMITERS[key]


def _browser_scope(request):
    from .. import browser as browser_mod

    entries = tuple(request.targets) or (str(request.parameters.get("url") or ""),)
    # The policy engine already authorized these targets, so private RFC1918 space inside
    # them is intentional. Metadata/link-local and out-of-scope requests are still refused.
    return browser_mod.Scope(entries, allow_private=True)


def _browser_material(request, secrets):
    from .. import sessions as sessions_mod

    for credential_id in request.credential_ids:
        text = (secrets or {}).get(credential_id)
        if text:
            return credential_id, sessions_mod.parse_material(text)
    return "", None


def _browser_call(transport, request, callback):
    engine = getattr(transport, "browser", None)
    if engine is not None:
        return callback(engine)
    from .. import browser as browser_mod

    with browser_mod.BrowserEngine(_browser_scope(request), allow_private=True) as owned:
        return callback(owned)


def _browser_navigate(transport, request, secrets=None):
    url = str(request.parameters.get("url") or (request.targets[0] if request.targets else ""))
    _credential_id, material = _browser_material(request, secrets)
    capture = bool(request.parameters.get("capture_network", False))
    snapshot = _browser_call(
        transport,
        request,
        lambda engine: engine.navigate(url, material, capture_network=capture),
    )
    return ActionResult(
        "succeeded",
        "rendered",
        facts=(("browser_render", url, 0, snapshot.to_dict()),),
    )


def _browser_authenticated(transport, request, secrets=None):
    url = str(request.parameters.get("url") or (request.targets[0] if request.targets else ""))
    credential_id, material = _browser_material(request, secrets)
    if material is None:
        return ActionResult("failed", "missing_credential")
    snapshot = _browser_call(transport, request, lambda engine: engine.navigate(url, material))
    authenticated = snapshot.status is not None and snapshot.status < 400
    auth_value = {
        "credential_id": credential_id,
        "authenticated": authenticated,
        "role_hint": "",
        "status": snapshot.status,
    }
    return ActionResult(
        "succeeded",
        "authenticated" if authenticated else "unauthenticated",
        facts=(
            ("browser_render", url, 0, snapshot.to_dict()),
            ("auth_result", url, 0, auth_value),
        ),
    )


def _browser_sinks(transport, request, secrets=None):
    url = str(request.parameters.get("url") or (request.targets[0] if request.targets else ""))
    _credential_id, material = _browser_material(request, secrets)
    result = _browser_call(transport, request, lambda engine: engine.dom_sinks(url, material))
    return ActionResult("succeeded", "dom_sinks", facts=(("browser_render", url, 0, result),))


def _browser_forms(transport, request, secrets=None):
    url = str(request.parameters.get("url") or (request.targets[0] if request.targets else ""))
    _credential_id, material = _browser_material(request, secrets)
    result = _browser_call(transport, request, lambda engine: engine.form_inventory(url, material))
    return ActionResult("succeeded", "form_inventory", facts=(("browser_render", url, 0, result),))


def _browser_crawl(transport, request, secrets=None):
    url = str(request.parameters.get("url") or (request.targets[0] if request.targets else ""))
    _credential_id, material = _browser_material(request, secrets)
    params = request.parameters
    pages = _browser_call(
        transport,
        request,
        lambda engine: engine.crawl(
            url,
            material,
            max_pages=int(params.get("max_pages", 10)),
            max_depth=int(params.get("max_depth", 1)),
            same_origin=bool(params.get("same_origin", True)),
            capture_network=bool(params.get("capture_network", False)),
            exclude=tuple(str(item) for item in params.get("exclude", [])),
        ),
    )
    if not pages:
        return ActionResult("failed", "no_pages")
    facts = tuple(("browser_render", page.get("url", url), 0, page) for page in pages)
    return ActionResult("succeeded", f"crawled_{len(pages)}", facts=facts)


def _browser_xss(transport, request, secrets=None):
    url = str(request.parameters.get("url") or (request.targets[0] if request.targets else ""))
    param = str(request.parameters.get("param") or "q")
    _credential_id, material = _browser_material(request, secrets)
    result = _browser_call(
        transport, request, lambda engine: engine.xss_canary(url, param, material)
    )
    return _xss_result(url, result)


def _browser_xss_dom(transport, request, secrets=None):
    url = str(request.parameters.get("url") or (request.targets[0] if request.targets else ""))
    param = str(request.parameters.get("param") or "q")
    _credential_id, material = _browser_material(request, secrets)
    result = _browser_call(transport, request, lambda engine: engine.xss_dom(url, param, material))
    query = result["variants"].get("query", {})
    value = {
        "status": query.get("status"),
        "final_url": query.get("url", ""),
        "title": query.get("title", ""),
        "dom_sha256": query.get("dom_sha256", ""),
        "dom_bytes": query.get("dom_bytes", 0),
        "console": [],
        "xss_dom": result,
    }
    return _xss_result(url, result, value=value)


def _xss_result(url, result, value=None):
    if result["executed"]:
        detail = "xss_executed"
    elif result["reflected"]:
        detail = "xss_reflected"
    else:
        detail = "no_xss"
    if value is None:
        value = {
            "status": result["status"],
            "final_url": result["final_url"],
            "title": result["title"],
            "dom_sha256": result["dom_sha256"],
            "dom_bytes": result["dom_bytes"],
            "console": [],
            "xss": result,
        }
    return ActionResult("succeeded", detail, facts=(("browser_render", url, 0, value),))


def _proof_detail(module: str, injectable: bool) -> str:
    return f"proof_succeeded: {module}" if injectable else f"no_proof: {module}"


def _web_sqli_error(transport, request, secrets=None):
    from . import web

    result = web.sqli_error(request)
    return ActionResult(
        "succeeded",
        _proof_detail("sqli_error", result["injectable"]),
        facts=(("web_probe", web._url(request), 0, result),),
    )


def _web_sqli_boolean(transport, request, secrets=None):
    from . import web

    result = web.sqli_boolean(request)
    return ActionResult(
        "succeeded",
        _proof_detail("sqli_boolean", result["injectable"]),
        facts=(("web_probe", web._url(request), 0, result),),
    )


def _web_open_redirect(transport, request, secrets=None):
    from . import web

    result = web.open_redirect(request)
    return ActionResult(
        "succeeded",
        _proof_detail("open_redirect", result["injectable"]),
        facts=(("web_probe", web._url(request), 0, result),),
    )


def _web_xss_reflect(transport, request, secrets=None):
    from . import web

    result = web.xss_reflect(request)
    detail = "reflected" if result["reflected"] else "not_reflected"
    return ActionResult(
        "succeeded",
        detail,
        facts=(("web_probe", web._url(request), 0, result),),
    )


def _sbom_match(transport, request, secrets=None):
    asset_id = request.asset_ids[0] if request.asset_ids else ""
    value = {
        "purl": request.parameters.get("package", ""),
        "version": request.parameters.get("version", ""),
    }
    return ActionResult("succeeded", "sbom_match", facts=(("sbom_component", asset_id, 0, value),))


def _prove(transport, request, secrets=None):
    if hasattr(transport, "prove"):
        result = transport.prove(request.action_id, request, secrets)
    else:
        from .prove import Prover
        from .tier_b import CleanupRegistry

        registry = CleanupRegistry()
        result = Prover().prove(request.action_id, request, secrets, registry=registry)
        failures = registry.run_all()
        if failures:
            return ActionResult("failed", "cleanup_failed: " + "; ".join(failures))
    return ActionResult(
        result.get("status", "succeeded"),
        result.get("detail", "proof"),
        facts=tuple(result.get("facts", ())),
    )


HANDLERS = {
    "confirm.reachability": tier_a.run_reachability,
    "confirm.banner": tier_a.run_banner,
    "confirm.http_status": tier_a.run_http_status,
    "recon.http_fingerprint": tier_a.run_http_status,
    "recon.sbom_match": _sbom_match,
    "recon.tls_inspect": tier_a.run_tls_inspect,
    "recon.auth_check": tier_a.run_auth_check,
    "recon.package_inventory": tier_a.run_package_inventory,
    "browser.navigate": _browser_navigate,
    "browser.authenticated": _browser_authenticated,
    "browser.dom_sinks": _browser_sinks,
    "browser.form_inventory": _browser_forms,
    "browser.crawl": _browser_crawl,
    "browser.xss_canary": _browser_xss,
    "browser.xss_dom": _browser_xss_dom,
    "web.sqli_error": _web_sqli_error,
    "web.sqli_boolean": _web_sqli_boolean,
    "web.open_redirect": _web_open_redirect,
    "web.xss_reflect": _web_xss_reflect,
    "prove.ssrf_canary": _prove,
    "prove.auth_bypass_read": _prove,
    "prove.marker_write": _prove,
    "prove.default_credential": _prove,
}


def _artifact_hash(value: dict) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _addr_port(request):
    addr = request.parameters.get("addr") or (request.targets[0] if request.targets else "")
    port = request.parameters.get("port")
    return str(addr or ""), port


def _prior_reachability(store, request):
    """Prime the monitor from the newest reachability fact for this target.

    `None` means there is no prior evidence, so the first failed probe establishes the
    baseline instead of being reported as distress (SPEC §5.4).
    """
    addr, port = _addr_port(request)
    if not addr:
        return None
    subjects = [f"{addr}:{port}/tcp"] if port else []
    subjects.append(addr)
    for subject in subjects:
        row = store.db.execute(
            "SELECT value_json FROM asset_facts WHERE kind='reachability' AND subject=? "
            "ORDER BY last_seen DESC LIMIT 1",
            (subject,),
        ).fetchone()
        if row is not None:
            try:
                return bool(json.loads(row["value_json"]).get("tcp_connect"))
            except (ValueError, TypeError):
                return None
    return None


def _signal_from_result(result: ActionResult) -> Signal:
    """Translate what the action observed into a monitor signal."""
    reachable = None
    latency = None
    response_bytes = 0
    error = result.status == "failed"
    for kind, _addr, _port, value in result.facts:
        if kind == "reachability":
            reachable = bool(value.get("tcp_connect"))
            latency = value.get("latency_ms")
        elif kind == "service_banner":
            try:
                response_bytes = max(response_bytes, int(value.get("bytes") or 0))
            except (TypeError, ValueError):
                pass
        elif kind == "http_metadata" and value.get("status") is None:
            error = True
    return Signal(
        latency_ms=latency,
        error=error,
        response_bytes=response_bytes,
        reachable=reachable,
    )


def _record_facts(store, request, action_id, result, now):
    recorded = []
    for kind, addr, port, value in result.facts:
        asset_id = request.asset_ids[0] if request.asset_ids else ids.asset_id(str(addr))
        subject = f"{addr}:{port}/tcp" if port else str(addr)
        digest = _artifact_hash(value)
        if kind == "reachability":
            fact = facts_mod.record_reachability(
                asset_id,
                subject,
                source_action_id=action_id,
                artifact_hash=digest,
                observed_at=now,
                tcp_connect=bool(value.get("tcp_connect")),
                latency_ms=value.get("latency_ms"),
            )
        elif kind == "service_banner":
            fact = facts_mod.record_banner(
                asset_id,
                subject,
                source_action_id=action_id,
                artifact_hash=digest,
                observed_at=now,
                version="",
                extra={"bytes": value.get("bytes", 0)},
            )
        elif kind == "sbom_component":
            fact = facts_mod.record_sbom_component(
                asset_id,
                purl=value.get("purl", ""),
                version=value.get("version", ""),
                source="recon",
                artifact_hash=digest,
                observed_at=now,
                source_action_id=action_id,
            )
        elif kind == "service_binding":
            fact = facts_mod.record_binding(
                asset_id,
                value.get("subject") or subject,
                package=value.get("package", ""),
                installed_version=value.get("installed_version", ""),
                artifact_hash=digest,
                observed_at=now,
                source_action_id=action_id,
                process=value.get("process", ""),
                evidence_hash=value.get("evidence_hash", ""),
            )
        elif kind == "tls_certificate":
            fact = facts_mod.record_tls_certificate(
                asset_id,
                subject,
                source_action_id=action_id,
                artifact_hash=digest,
                observed_at=now,
                cert_subject=value.get("subject", ""),
                issuer=value.get("issuer", ""),
                not_before=value.get("not_before"),
                not_after=value.get("not_after"),
                sha256=value.get("sha256", ""),
            )
        elif kind == "browser_render":
            standard = {"url", "status", "title", "dom_sha256", "dom_bytes", "console"}
            extra = {key: item for key, item in value.items() if key not in standard}
            fact = facts_mod.record_browser_render(
                asset_id,
                subject,
                url=value.get("url", subject),
                status=value.get("status"),
                title=value.get("title", ""),
                dom_sha256=value.get("dom_sha256", ""),
                dom_bytes=value.get("dom_bytes", 0),
                console=value.get("console", []),
                source_action_id=action_id,
                artifact_hash=digest,
                observed_at=now,
                extra=extra or None,
            )
        elif kind == "web_probe":
            result = {
                key: item for key, item in value.items() if key not in ("module", "injectable")
            }
            fact = facts_mod.record_web_probe(
                asset_id,
                subject,
                module=value.get("module", ""),
                injectable=bool(value.get("injectable")),
                result=result,
                source_action_id=action_id,
                artifact_hash=digest,
                observed_at=now,
            )
        elif kind == "auth_result":
            fact = facts_mod.record_auth_result(
                asset_id,
                subject,
                credential_id=value.get("credential_id", ""),
                source_action_id=action_id,
                artifact_hash=digest,
                observed_at=now,
                authenticated=bool(value.get("authenticated")),
                role_hint=value.get("role_hint", ""),
            )
        else:
            fact = facts_mod.record_http_metadata(
                asset_id,
                subject,
                source_action_id=action_id,
                artifact_hash=digest,
                observed_at=now,
                status=value.get("status"),
                server=value.get("server", ""),
            )
        recorded.append(store.record_fact(fact))
    return recorded


def execute(
    store,
    config,
    roe,
    request,
    transport=None,
    credentials=None,
    now=None,
    monitor=None,
    budget=None,
    signature_ok=True,
    catalog=None,
):
    now = time.time() if now is None else now
    if store.abort_requested() is not None:
        return {"status": "aborted", "reason": "kill_switch"}
    catalog = CATALOG if catalog is None else catalog
    transport = transport or tier_a.Transport()
    decision = authorize(
        request,
        roe,
        now,
        budget=budget,
        catalog=catalog,
        credentials=credentials,
        signature_ok=signature_ok,
        max_tier=config.agent.max_tier,
        per_asset_cap=config.agent.max_tasks_per_asset_per_hour,
    )
    if decision.allowed and request.plan_id:
        from ..plans import execution_gate

        plan_ok, plan_check = execution_gate(store, request.plan_id, now)
        if not plan_ok:
            decision = type(decision)(False, "plan_not_approved", plan_check)
    if (
        decision.allowed
        and catalog.get(request.action_id, {}).get("tier") == "B"
        and not request.plan_id
    ):
        decision = type(decision)(False, "dry_run", "plan_required")
    action_row = str(uuid.uuid4())
    store.db.execute(
        """INSERT INTO actions
        (id, plan_id, step_ordinal, action_id, tier, roe_id, targets_json, parameters_json,
         credential_ids_json, requested_at, requested_by, decision, reason_code, status,
         approved_plan_id)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            action_row,
            request.plan_id,
            request.step_ordinal,
            request.action_id,
            request.tier,
            roe.id,
            json.dumps(list(request.targets)),
            json.dumps(request.parameters),
            json.dumps(list(request.credential_ids)),
            now,
            "agent",
            "ALLOW" if decision.allowed else "DENY",
            decision.reason_code,
            "authorized" if decision.allowed else "denied",
            request.plan_id,
        ),
    )
    if not decision.allowed:
        store.event(
            "action_denied", {"action_id": request.action_id, "reason_code": decision.reason_code}
        )
        notify_mod.emit(
            store,
            config,
            "action_denied",
            "warning",
            f"Action {request.action_id} denied: {decision.reason_code}",
            {"action_id": request.action_id, "reason_code": decision.reason_code},
            now=now,
        )
        store.db.commit()
        return {"status": "denied", "reason": decision.reason_code}
    store.event(
        "action_authorized",
        {"action_id": request.action_id, "roe_id": roe.id, "targets": list(request.targets)},
    )
    notify_mod.emit(
        store,
        config,
        "action_authorized",
        "info",
        f"Action {request.action_id} authorized",
        {"action_id": request.action_id, "roe_id": roe.id},
        now=now,
    )
    monitor = monitor or ExecutionMonitor(
        config.monitor, config.agent, was_reachable=_prior_reachability(store, request)
    )
    secrets = {}
    for credential_id in request.credential_ids:
        try:
            secrets[credential_id] = credentials_mod.resolve_credential(
                store, config, credential_id
            )
        except credentials_mod.CredentialError:
            secrets[credential_id] = None
    handler = HANDLERS.get(request.action_id)
    spec = catalog.get(request.action_id, {})
    errors = _schema.validate(request.parameters, spec.get("parameter_schema", {}))
    if errors:
        result = ActionResult("failed", "invalid_parameters: " + "; ".join(errors))
    elif handler is None:
        result = ActionResult("failed", "unsupported_action")
    else:
        limiter = _limiter(config)
        limiter.acquire()
        try:
            result = handler(transport, request, secrets)
        except Exception as exc:  # noqa: BLE001 - a failed probe must be recorded, not crash
            result = ActionResult("failed", f"{type(exc).__name__}: {exc}")
        finally:
            limiter.release()
    monitor.observe(_signal_from_result(result))
    if monitor.should_abort():
        reason = monitor.abort_reason()
        observed = monitor.last_observed
        store.event(
            "monitor_anomaly",
            {
                "action_id": request.action_id,
                "signal_kind": reason,
                "observed_value": observed["observed_value"],
                "threshold": observed["threshold"],
                "aborted": True,
            },
        )
        notify_mod.emit(
            store,
            config,
            "monitor_anomaly",
            "warning",
            f"Action {request.action_id} aborted by monitor: {reason}",
            {"action_id": request.action_id, "signal_kind": reason},
            now=now,
        )
        # A monitored abort is a failure, never refutation credit (SPEC §5.4, §5.7).
        result = ActionResult("failed", f"monitor_anomaly: {reason}")
    if result.detail.startswith("cleanup_failed"):
        # A failed cleanup means the target may be in an unknown state (SPEC §6, §9).
        store.event("cleanup_failed", {"action_id": request.action_id})
        notify_mod.emit(
            store,
            config,
            "cleanup_failed",
            "critical",
            f"Action {request.action_id} failed to clean up: {result.detail}",
            {"action_id": request.action_id},
            now=now,
        )
        if request.plan_id:
            store.db.execute("UPDATE plans SET status='failed' WHERE id=?", (request.plan_id,))
    out_facts = _record_facts(store, request, action_row, result, now) if result.facts else []
    outcome = None
    if result.detail.startswith("cleanup_failed") and request.finding_ids:
        outcome = "cleanup_failed"
    elif result.detail.startswith("proof_succeeded") and request.finding_ids:
        outcome = "proof_succeeded"
    elif result.detail == "reachable" and request.finding_ids:
        outcome = "confirmed"
    elif result.detail == "unreachable" and request.finding_ids:
        outcome = "refuted"
    elif result.status == "failed" and request.finding_ids:
        outcome = "failed"
    if outcome:
        store.apply_action_result(request.finding_ids, outcome, action_row, now)
    store.db.execute(
        "UPDATE actions SET status=?, finished_at=?, result_json=? WHERE id=?",
        (result.status, now, json.dumps({"detail": result.detail}), action_row),
    )
    store.db.commit()
    notify_mod.emit(
        store,
        config,
        "action_completed",
        "info",
        f"Action {request.action_id} {result.status}",
        {"action_id": request.action_id, "status": result.status},
        now=now,
    )
    return {
        "status": result.status,
        "action_row": action_row,
        "detail": result.detail,
        "facts": out_facts,
        "finding_outcome": outcome,
        "reason": decision.reason_code,
    }
