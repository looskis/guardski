from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit

from .actions import CATALOG, ActionRequest
from .roe import RoE

HOST_SCOPED_ACTIONS = frozenset(
    {
        "recon.nmap_rescan",
        "recon.nuclei_targeted",
        "recon.http_fingerprint",
        "recon.tls_inspect",
        "recon.auth_check",
        "confirm.reachability",
        "confirm.banner",
        "confirm.http_status",
        "prove.ssrf_canary",
        "prove.auth_bypass_read",
        "prove.marker_write",
        "prove.default_credential",
        "chain.sequence",
        "browser.navigate",
        "browser.authenticated",
        "browser.dom_sinks",
        "browser.form_inventory",
        "browser.crawl",
        "browser.xss_canary",
        "browser.xss_dom",
        "web.sqli_error",
        "web.sqli_boolean",
        "web.open_redirect",
        "web.xss_reflect",
    }
)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason_code: str
    detail: str = ""


@dataclass
class BudgetState:
    tasks_this_hour: int = 0
    per_asset: dict = field(default_factory=dict)


def expand_targets(targets: tuple[str, ...], allow_cidrs: tuple[str, ...] = ()) -> list[str]:
    expanded: list[str] = []
    for target in targets:
        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError:
            expanded.append(target)
            continue
        if network.num_addresses == 1:
            expanded.append(str(network.network_address))
        else:
            for address in network.hosts():
                expanded.append(str(address))
    return expanded


def _in_window(roe: RoE, now: float) -> bool:
    if not roe.time_windows:
        return True
    moment = datetime.fromtimestamp(now, UTC)
    for window in roe.time_windows:
        if window.days and moment.weekday() not in window.days:
            continue
        current = moment.strftime("%H:%M")
        if window.start <= current <= window.end:
            return True
    return False


def authorize(
    action: ActionRequest,
    roe: RoE,
    now: float,
    budget: BudgetState | None = None,
    catalog: dict | None = None,
    credentials: dict | None = None,
    signature_ok: bool = True,
    max_tier: str | None = None,
    per_asset_cap: int | None = None,
) -> Decision:
    catalog = CATALOG if catalog is None else catalog
    credentials = credentials or {}
    if not signature_ok:
        return Decision(False, "roe_invalid", "signature invalid")
    if now > roe.expires_at or now < roe.issued_at:
        return Decision(False, "roe_expired", "outside the RoE validity window")
    spec = catalog.get(action.action_id)
    if spec is None or action.action_id not in roe.allowed_actions:
        return Decision(False, "action_not_allowed", action.action_id)
    if action.action_id in roe.denied_actions:
        return Decision(False, "action_denied", action.action_id)
    if action.action_id.startswith("recon.") and not roe.discovery:
        return Decision(False, "discovery_disabled", action.action_id)
    if spec.get("hard_stop_class"):
        return Decision(False, "hard_stop", str(spec["hard_stop_class"]))
    if action.tier != spec.get("tier"):
        return Decision(False, "tier_mismatch", f"{action.tier} != {spec.get('tier')}")
    tier = spec.get("tier", "C")
    ceiling = roe.max_tier
    if max_tier and max_tier < ceiling:
        ceiling = max_tier
    if tier > ceiling:
        return Decision(False, "tier_too_high", tier)
    expanded = expand_targets(action.targets, roe.scope_allow)
    allow_hosts = _host_patterns(roe.scope_allow)
    exclude_hosts = _host_patterns(roe.scope_exclude)
    host_scoped = action.action_id in HOST_SCOPED_ACTIONS
    for address in expanded:
        host = address if _is_ip(address) else _hostname(address)
        if _is_ip(host):
            if not any(_in_cidr(host, c) for c in roe.scope_allow if _is_network(c)):
                return Decision(False, "target_out_of_scope", address)
            if any(_in_cidr(host, c) for c in roe.scope_exclude if _is_network(c)):
                return Decision(False, "target_excluded", address)
            continue
        if not host_scoped:
            # Asset-local actions (for example an offline SBOM match) carry an
            # asset identifier, not a network destination.
            continue
        if not host:
            return Decision(False, "target_out_of_scope", address)
        if not _host_in(host, allow_hosts):
            return Decision(False, "target_out_of_scope", address)
        if _host_in(host, exclude_hosts):
            return Decision(False, "target_excluded", address)
    if not _in_window(roe, now):
        return Decision(False, "outside_time_window", str(now))
    if action.intensity < 1 or action.intensity > roe.max_intensity:
        return Decision(False, "intensity_exceeded", str(action.intensity))
    for credential_id in action.credential_ids:
        if credential_id not in roe.credentials:
            return Decision(False, "credential_missing", credential_id)
        record = credentials.get(credential_id)
        if record is None:
            return Decision(False, "credential_missing", credential_id)
        if record.get("expires_at") is not None and record["expires_at"] <= now:
            return Decision(False, "credential_expired", credential_id)
        scope = record.get("scope", [])
        cred_hosts = _host_patterns(tuple(scope))
        for address in expanded:
            host = address if _is_ip(address) else _hostname(address)
            if _is_ip(host):
                if not any(_in_cidr(host, c) for c in scope if _is_network(c)):
                    return Decision(False, "credential_out_of_scope", credential_id)
            elif host_scoped:
                if not _host_in(host, cred_hosts):
                    return Decision(False, "credential_out_of_scope", credential_id)
    if budget is not None:
        if budget.tasks_this_hour >= roe.max_tasks_per_hour:
            return Decision(False, "budget_exhausted", "hourly")
        if per_asset_cap:
            for asset in action.asset_ids:
                if budget.per_asset.get(asset, 0) >= per_asset_cap:
                    return Decision(False, "budget_exhausted", f"asset:{asset}")
    return Decision(True, "ok", "")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _hostname(value: str) -> str:
    """Extract a lowercase hostname from a URL, host:port pair, or bare host."""
    text = value.strip().lower()
    if not text:
        return ""
    if "://" in text:
        return (urlsplit(text).hostname or "").rstrip(".")
    if text.startswith("["):  # bracketed IPv6 literal
        end = text.find("]")
        return text[1:end] if end > 0 else ""
    if text.count(":") == 1:
        host, _, port = text.partition(":")
        if port.isdigit():
            return host.rstrip(".")
    if text.count(":") > 1:  # bare IPv6 literal
        return ""
    return text.split("/", 1)[0].rstrip(".")


def _is_network(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def _host_patterns(entries: tuple[str, ...]) -> list[str]:
    patterns = []
    for entry in entries:
        if _is_network(entry):
            continue
        host = _hostname(entry)
        if not host:
            continue
        if host.startswith("*."):
            host = host[2:]
        patterns.append(host)
    return patterns


def _host_in(host: str, patterns: list[str]) -> bool:
    return any(host == pattern or host.endswith("." + pattern) for pattern in patterns)


def _in_cidr(address: str, cidr: str) -> bool:
    try:
        return ipaddress.ip_address(address) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
