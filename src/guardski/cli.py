from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import signal
import sys
from datetime import datetime
from pathlib import Path
from threading import Event

from . import __version__
from . import backup as backup_mod
from . import cmdb as cmdb_mod
from . import compliance as compliance_mod
from . import credentials as credentials_mod
from . import eval as eval_mod
from . import exposure as exposure_mod
from . import identity as identity_mod
from . import ingest as ingest_mod
from . import intel as intel_mod
from . import metrics as metrics_mod
from . import plans as plans_mod
from . import roe as roe_mod
from . import sbom as sbom_mod
from . import sessions as sessions_mod
from . import topology as topology_mod
from .config import load_config, write_starter
from .evidence import export_bundle, sign_bundle, verify_bundle, verify_bundle_signature
from .providers import build_provider
from .reasoning.agent import generate_plan
from .reasoning.discovery import run_cycle
from .scheduler import run
from .store import STATUSES, Store


def emit(value: object) -> None:
    print(json.dumps(value, indent=2))


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description="On-premises security scanning and evidence")
    root.add_argument("--version", action="version", version=f"Guardski {__version__}")
    root.add_argument("--config", type=Path, default=Path("guardski.toml"))
    commands = root.add_subparsers(dest="command", required=True)
    commands.add_parser("check", help="Validate configuration and required scanner availability")
    init_cmd = commands.add_parser("init", help="Write a starter configuration file")
    init_cmd.add_argument("--path", type=Path, default=Path("guardski.toml"))
    init_cmd.add_argument("--force", action="store_true", help="Overwrite an existing file")
    commands.add_parser("run", help="Run the persistent scheduler")
    exposure = commands.add_parser(
        "exposure", help="Passive external-surface triage and disclosure routing"
    )
    exp = exposure.add_subparsers(dest="exposure_action", required=True)
    exp_import = exp.add_parser("import", help="Import a company/target manifest")
    exp_import.add_argument("input", type=Path)
    exp_import.add_argument("--yc-data", type=Path)
    exp_import.add_argument("--db", type=Path, default=exposure_mod.DEFAULT_DB)
    exp_probe = exp.add_parser("probe", help="Probe public pages (read-only GET + TLS)")
    exp_probe.add_argument("--db", type=Path, default=exposure_mod.DEFAULT_DB)
    exp_probe.add_argument("--slug")
    exp_probe.add_argument("--authorization", choices=exposure_mod.AUTHORIZATION_STATES)
    exp_probe.add_argument("--status")
    exp_probe.add_argument("--limit", type=int)
    exp_probe.add_argument("--offset", type=int, default=0)
    exp_probe.add_argument("--retry-errors", action="store_true")
    exp_probe.add_argument("--concurrency", type=int, default=6)
    exp_probe.add_argument("--rate-limit", type=float, default=3.0)
    exp_probe.add_argument("--timeout", type=float, default=15.0)
    exp_status = exp.add_parser("status", help="Summarize exposure coverage")
    exp_status.add_argument("--db", type=Path, default=exposure_mod.DEFAULT_DB)
    exp_findings = exp.add_parser("findings", help="List current exposure observations")
    exp_findings.add_argument("--db", type=Path, default=exposure_mod.DEFAULT_DB)
    exp_findings.add_argument("--slug")
    exp_findings.add_argument("--min-severity", default="MEDIUM")
    exp_findings.add_argument("--format", choices=["json", "csv"], default="json")
    exp_report = exp.add_parser("report", help="Render disclosure-ready reports")
    exp_report.add_argument("--db", type=Path, default=exposure_mod.DEFAULT_DB)
    exp_report.add_argument("--slug")
    exp_report.add_argument("--all", action="store_true", help="Include clean companies")
    exp_report.add_argument("--include-nonlive", action="store_true")
    exp_report.add_argument("--include-inactive", action="store_true")
    exp_report.add_argument("--authorization", choices=exposure_mod.AUTHORIZATION_STATES)
    exp_report.add_argument("--min-severity", default="MEDIUM")
    exp_report.add_argument(
        "--sender", default="an independent security researcher", help="Reporter name/contact"
    )
    exp_report.add_argument("--output", type=Path, default=Path("runs/reports"))
    exp_channels = exp.add_parser("channels", help="List published security channels")
    exp_channels.add_argument("--db", type=Path, default=exposure_mod.DEFAULT_DB)
    exp_channels.add_argument("--format", choices=["json", "csv"], default="json")
    exp_auth = exp.add_parser(
        "authorize", help="Record a human-reviewed authorization for active testing"
    )
    exp_auth.add_argument("--db", type=Path, default=exposure_mod.DEFAULT_DB)
    exp_auth.add_argument("--slug", required=True)
    exp_auth.add_argument("--evidence", required=True)
    exp_auth.add_argument("--reviewed-by", required=True)
    exp_auth.add_argument("--expires", required=True)
    exp_auth.add_argument("--scope", action="append", required=True)
    exp_auth.add_argument("--notes", default="")
    exp_auth.add_argument(
        "--confirm",
        action="store_true",
        help="Confirm that a human reviewed the program scope and time window",
    )
    exp_authorized = exp.add_parser("authorized", help="List active authorizations")
    exp_authorized.add_argument("--db", type=Path, default=exposure_mod.DEFAULT_DB)
    exp_github = exp.add_parser(
        "github", help="Discover public GitHub repos for PR-able remediation"
    )
    exp_github.add_argument("--db", type=Path, default=exposure_mod.DEFAULT_DB)
    exp_github.add_argument("--slug")
    exp_github.add_argument("--status")
    exp_github.add_argument("--limit", type=int)
    exp_github.add_argument("--offset", type=int, default=0)
    exp_github.add_argument("--refresh", action="store_true")
    exp_github.add_argument("--only-verify", action="store_true")
    exp_github.add_argument("--skip-verify", action="store_true")
    exp_github.add_argument("--concurrency", type=int, default=8)
    exp_github.add_argument("--verify-concurrency", type=int, default=4)
    exp_github.add_argument("--rate-limit", type=float, default=10.0)
    exp_github.add_argument("--timeout", type=float, default=10.0)
    exp_github.add_argument("--output", type=Path, default=Path("runs/reports/github"))
    exp_roe = exp.add_parser(
        "roe-draft", help="Emit unsigned RoE/config drafts for authorized and VDP-listed targets"
    )
    exp_roe.add_argument("--db", type=Path, default=exposure_mod.DEFAULT_DB)
    exp_roe.add_argument("--output", type=Path, default=Path("runs/roe-drafts"))
    scan = commands.add_parser("scan", help="Scan configured targets once")
    scan.add_argument("--target")
    commands.add_parser("status", help="Show target coverage and daemon health")
    commands.add_parser(
        "health", help="Exit successfully only while the daemon heartbeat is current"
    )
    history = commands.add_parser("history", help="Show recent scan runs")
    history.add_argument("--limit", type=int, default=50)
    findings = commands.add_parser("findings", help="Show findings with ownership and SLA status")
    findings.add_argument("--overdue", action="store_true")
    findings.add_argument("--status", choices=STATUSES)
    findings.add_argument("--format", choices=["json", "sarif", "csv"], default="json")
    triage = commands.add_parser("triage", help="Record a remediation decision and audit event")
    triage.add_argument("finding_id")
    triage.add_argument("--status", choices=STATUSES, required=True)
    triage.add_argument("--actor", required=True)
    triage.add_argument("--reason", required=True)
    triage.add_argument("--owner")
    triage.add_argument("--risk-until", help="ISO 8601 timestamp with timezone")
    export = commands.add_parser("export", help="Export a consistent, checksummed evidence bundle")
    export.add_argument("--output", type=Path, required=True)
    export.add_argument("--sign", action="store_true")
    export.add_argument("--key", type=Path)
    verify = commands.add_parser("verify", help="Verify an evidence bundle (no config required)")
    verify.add_argument("bundle", type=Path)
    verify.add_argument("--signature", type=Path)
    verify.add_argument("--public-key", type=Path)
    signbundle = commands.add_parser("sign-bundle", help="Sign an evidence bundle (Ed25519)")
    signbundle.add_argument("bundle", type=Path)
    signbundle.add_argument("--key", required=True, type=Path)
    backup_cmd = commands.add_parser("backup", help="Back up the state directory")
    backup_cmd.add_argument("--output", required=True, type=Path)
    restore_cmd = commands.add_parser("restore", help="Restore a state-directory backup")
    restore_cmd.add_argument("--input", required=True, type=Path)
    restore_cmd.add_argument("--state-dir", required=True, type=Path)
    restore_cmd.add_argument("--force", action="store_true")
    commands.add_parser("verify-audit", help="Verify the local audit hash chain")
    commands.add_parser(
        "gate", help="Fail for coverage gaps, overdue issues, or open HIGH/CRITICAL issues"
    )
    plan = commands.add_parser("plan", help="Generate an exploitation plan from the graph")
    plan.add_argument("--scope")
    plan.add_argument("--wait", action="store_true")
    commands.add_parser("plans", help="List generated plans")
    show_plan = commands.add_parser("show-plan", help="Show a plan, narrative, and steps")
    show_plan.add_argument("plan_id")
    show_context = commands.add_parser("show-context", help="Show the bundle/prompt the model saw")
    show_context.add_argument("plan_id")
    discover = commands.add_parser("discover", help="Run one discovery cycle")
    discover.add_argument("--scope")
    discover.add_argument("--dry-run", action="store_true")
    inv = commands.add_parser("investigations", help="List long-lived hypotheses")
    inv.add_argument("--status", default="open")
    abandon = commands.add_parser("abandon-investigation", help="Abandon a hypothesis")
    abandon.add_argument("investigation_id")
    abandon.add_argument("--actor", required=True)
    abandon.add_argument("--reason", required=True)
    changes = commands.add_parser("changes", help="Findings added or resolved since a time")
    changes.add_argument("--since", type=float, required=True)
    facts_cmd = commands.add_parser("facts", help="List or import recorded asset facts")
    facts_cmd.add_argument("action", nargs="?", choices=["import"])
    facts_cmd.add_argument("file", nargs="?")
    facts_cmd.add_argument("--target")
    facts_cmd.add_argument("--actor")
    tasks_cmd = commands.add_parser("tasks", help="Discovery request queue")
    tasks_cmd.add_argument("action", nargs="?", choices=["deny", "expire"])
    tasks_cmd.add_argument("task_id", nargs="?")
    tasks_cmd.add_argument("--actor")
    tasks_cmd.add_argument("--reason")
    abort_cmd = commands.add_parser("abort", help="Kill switch: abort further actions")
    abort_cmd.add_argument("--actor", default="operator")
    abort_cmd.add_argument("--clear", action="store_true")
    validate_cmd = commands.add_parser("validate", help="Run Tier-A validation for a plan")
    validate_cmd.add_argument("--plan", required=True)
    validate_cmd.add_argument("--actor", default="operator")
    validate_cmd.add_argument("--dry-run", action="store_true")
    sbom_cmd = commands.add_parser("sbom", help="Generate a CycloneDX SBOM from facts")
    sbom_cmd.add_argument("--output", required=True, type=Path)
    sbom_cmd.add_argument("--asset")
    topo_cmd = commands.add_parser("topology", help="Measure network paths between assets")
    topo_cmd.add_argument("action", choices=["trace"])
    topo_cmd.add_argument("--actor", required=True)
    commands.add_parser("eval", help="Run the agent eval harness")
    intel = commands.add_parser("intel", help="Offline vulnerability intelligence")
    intel.add_argument("action", choices=["import", "status", "fetch"])
    intel.add_argument("file", nargs="?")
    intel.add_argument("--kind", choices=["kev", "epss", "nvd", "osv"])
    intel.add_argument("--actor")
    intel.add_argument("--url")
    intel.add_argument("--output")
    intel.add_argument("--sha256")
    ingest = commands.add_parser("ingest", help="Import external findings")
    ingest.add_argument("format", choices=["sarif", "code-scanning", "dependabot"])
    ingest.add_argument("file")
    ingest.add_argument("--target", required=True)
    ingest.add_argument("--actor", required=True)
    commands.add_parser("model-probe", help="Record model runtime capabilities")
    approve = commands.add_parser("approve-plan", help="Approve a generated plan")
    approve.add_argument("plan_id")
    approve.add_argument("--actor", required=True)
    approve.add_argument("--valid-for")
    approve.add_argument("--signature", type=Path)
    reject = commands.add_parser("reject-plan", help="Reject a plan with a reason")
    reject.add_argument("plan_id")
    reject.add_argument("--actor", required=True)
    reject.add_argument("--reason", required=True)
    revalidate = commands.add_parser("revalidate-plan", help="Re-check a plan's cited evidence")
    revalidate.add_argument("plan_id")
    revalidate.add_argument("--actor", default="agent")
    dryrun = commands.add_parser("approve-dry-run", help="Approve a Tier-B dry run")
    dryrun.add_argument("plan_id")
    dryrun.add_argument("--actor", required=True)
    dryrun.add_argument("--signature", type=Path)
    approve_action = commands.add_parser(
        "approve-action", help="Approve one Tier-C action instance"
    )
    approve_action.add_argument("token")
    approve_action.add_argument("--actor", required=True)
    approve_action.add_argument("--valid-for", type=int)
    approve_action.add_argument("--signature", type=Path)
    roe = commands.add_parser("roe", help="Rules of engagement")
    roe.add_argument("action", choices=["verify"])
    roe.add_argument("file")
    cred = commands.add_parser("credential", help="Manage credential metadata")
    cred.add_argument("action", choices=["add", "list", "revoke"])
    cred.add_argument("credential_id", nargs="?")
    cred.add_argument("--kind")
    cred.add_argument("--scope", action="append", default=[])
    cred.add_argument("--ref")
    cred.add_argument("--actor")
    cred.add_argument("--signature", type=Path)
    session = commands.add_parser("session", help="Operator-provided authenticated web sessions")
    sess = session.add_subparsers(dest="session_action", required=True)
    sess_check = sess.add_parser("check", help="Validate session material (no values shown)")
    sess_check.add_argument("--credential", required=True)
    sess_headers = sess.add_parser("headers", help="Show headers for one in-scope URL")
    sess_headers.add_argument("--credential", required=True)
    sess_headers.add_argument("--url", required=True)
    sess_headers.add_argument("--allow-private", action="store_true")
    sess_headers.add_argument("--show-values", action="store_true")
    sess_diff = sess.add_parser("diff", help="Compare a low- and high-privilege session (GET-only)")
    sess_diff.add_argument("--baseline", required=True)
    sess_diff.add_argument("--candidate", required=True)
    sess_diff.add_argument("--urls", required=True, type=Path)
    sess_diff.add_argument("--output", required=True, type=Path)
    sess_diff.add_argument("--allow-private", action="store_true")
    sess_diff.add_argument("--timeout", type=float, default=15.0)
    sess_diff.add_argument("--delay", type=float, default=0.5)
    sess_diff.add_argument("--keep-query", action="store_true")
    sess_capture = sess.add_parser(
        "capture", help="Open a browser for operator login and save storage_state (0600)"
    )
    sess_capture.add_argument("--url", required=True)
    sess_capture.add_argument("--output", required=True, type=Path)
    sess_capture.add_argument("--scope", action="append", required=True)
    sess_capture.add_argument("--allow-private", action="store_true")
    sess_capture.add_argument("--wait-seconds", type=int, default=120)
    sess_capture.add_argument("--timeout", type=float, default=20.0)
    sess_capture.add_argument("--credential")
    sess_capture.add_argument("--actor")
    sess_capture.add_argument("--signature", type=Path)
    report = commands.add_parser("report", help="Render a compliance report pack")
    report.add_argument("--framework", choices=["pci", "ctem", "soc2"], required=True)
    report.add_argument("--output", required=True)
    metrics_cmd = commands.add_parser("metrics", help="Discovery efficacy metrics")
    metrics_cmd.add_argument("--since", type=float)
    sign_cmd = commands.add_parser("sign", help="Sign a message with the operator key")
    sign_cmd.add_argument("message")
    sign_cmd.add_argument("--key", required=True, type=Path)
    assets_cmd = commands.add_parser("assets", help="Import offline asset metadata (CMDB)")
    assets_cmd.add_argument("action", choices=["import"])
    assets_cmd.add_argument("file")
    assets_cmd.add_argument("--actor", required=True)
    identity_cmd = commands.add_parser(
        "identity", help="Import offline identity data (Entra ID/AD)"
    )
    identity_cmd.add_argument("action", choices=["import"])
    identity_cmd.add_argument("file")
    identity_cmd.add_argument("--actor", required=True)
    return root


def _run_exposure(args: argparse.Namespace) -> int:
    action = args.exposure_action
    if action == "import":
        companies = exposure_mod.load_manifest(args.input, args.yc_data)
        store = exposure_mod.ExposureStore(args.db)
        try:
            for company in companies:
                store.upsert_company(company)
            store.db.commit()
            emit(
                {
                    "imported": len(companies),
                    "with_homepage": sum(1 for c in companies if c.homepage),
                    "without_homepage": sum(1 for c in companies if not c.homepage),
                    "db": str(args.db),
                }
            )
        finally:
            store.close()
        return 0
    store = exposure_mod.ExposureStore(args.db)
    try:
        if action == "probe":
            if args.limit is not None and args.limit < 0:
                raise ValueError("--limit must be non-negative")
            emit(
                exposure_mod.probe_all(
                    store,
                    limit=args.limit,
                    offset=args.offset,
                    slug=args.slug,
                    authorization=args.authorization,
                    status=args.status,
                    retry_errors=args.retry_errors,
                    concurrency=args.concurrency,
                    rate_limit=args.rate_limit,
                    timeout=args.timeout,
                )
            )
        elif action == "status":
            emit(store.summary())
        elif action == "findings":
            rows = [
                dict(row) for row in store.findings(min_severity=args.min_severity, slug=args.slug)
            ]
            if args.format == "csv":
                import csv

                writer = csv.writer(sys.stdout)
                writer.writerow(
                    ["slug", "severity", "rule", "title", "location", "first_seen", "last_seen"]
                )
                for row in rows:
                    writer.writerow(
                        [
                            row["slug"],
                            row["severity"],
                            row["rule"],
                            row["title"],
                            row["location"],
                            row["first_seen"],
                            row["last_seen"],
                        ]
                    )
            else:
                emit(rows)
        elif action == "report":
            written = exposure_mod.write_reports(
                store,
                args.output,
                slug=args.slug,
                min_severity=args.min_severity,
                all_companies=args.all,
                include_nonlive=args.include_nonlive,
                include_inactive=args.include_inactive,
                authorization=args.authorization,
                sender=args.sender,
            )
            emit({"reports": len(written), "output": str(args.output), "items": written})
        elif action == "channels":
            rows = [dict(row) for row in store.channels()]
            if args.format == "csv":
                import csv

                writer = csv.writer(sys.stdout)
                writer.writerow(["slug", "name", "domain", "authorization", "channel", "evidence"])
                for row in rows:
                    writer.writerow(
                        [
                            row["slug"],
                            row["name"],
                            row["domain"],
                            row["authorization"],
                            row["contact"] or row["vdp_url"],
                            row["authorization_evidence"],
                        ]
                    )
            else:
                emit(rows)
        elif action == "authorize":
            if not args.confirm:
                raise ValueError(
                    "authorize requires --confirm after reviewing the program scope and window"
                )
            expiration = datetime.fromisoformat(args.expires.replace("Z", "+00:00"))
            if expiration.tzinfo is None:
                raise ValueError("--expires requires an explicit timezone")
            emit(
                store.authorize(
                    args.slug,
                    evidence=args.evidence,
                    reviewed_by=args.reviewed_by,
                    scope=args.scope,
                    expires_at=expiration.timestamp(),
                    notes=args.notes,
                )
            )
        elif action == "authorized":
            emit([dict(row) for row in store.authorized()])
        elif action == "github":
            discovered = (
                {}
                if args.only_verify
                else exposure_mod.discover_github(
                    store,
                    limit=args.limit,
                    offset=args.offset,
                    slug=args.slug,
                    status=args.status,
                    refresh=args.refresh,
                    concurrency=args.concurrency,
                    rate_limit=args.rate_limit,
                    timeout=args.timeout,
                )
            )
            verified = (
                {}
                if args.skip_verify
                else exposure_mod.verify_github(
                    store,
                    concurrency=args.verify_concurrency,
                    refresh=args.refresh,
                )
            )
            report = exposure_mod.write_github_report(store, args.output)
            emit(
                {
                    "discover": discovered,
                    "verify": verified,
                    "summary": report["summary"],
                    "report": report["path"],
                    "csv": report["csv"],
                    "actionable": report["actionable"],
                }
            )
        elif action == "roe-draft":
            emit(exposure_mod.roe_draft(store, args.output))
        else:  # pragma: no cover - argparse enforces the choices
            raise ValueError(f"Unknown exposure action: {action}")
    finally:
        store.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    store = None
    try:
        if args.command == "verify":
            result = verify_bundle(args.bundle)
            if args.signature and args.public_key:
                result.update(
                    verify_bundle_signature(
                        args.bundle,
                        args.signature.read_text(),
                        args.public_key.read_text().strip(),
                    )
                )
            emit(result)
            return 0
        if args.command == "sign-bundle":
            emit(sign_bundle(args.bundle, args.key.read_text().strip()))
            return 0
        if args.command == "sign":
            from .signing import FileSigner

            signer = FileSigner(args.key.read_text().strip())
            emit(
                {
                    "fingerprint": signer.fingerprint(),
                    "signature": signer.sign(args.message.encode()),
                }
            )
            return 0
        if args.command == "restore":
            emit(backup_mod.restore(args.input, args.state_dir, args.force))
            return 0
        if args.command == "init":
            try:
                path = write_starter(args.path, args.force)
            except FileExistsError as exc:
                print(str(exc), file=sys.stderr)
                return 1
            emit({"config": str(path), "next": f"guardski --config {path} check"})
            return 0
        if args.command == "exposure":
            return _run_exposure(args)
        config = load_config(args.config)
        if args.command == "check":
            required = sorted({t.engine for t in config.targets})
            engines = {name: shutil.which(getattr(config, name)) for name in required}
            emit(
                {
                    "config_valid": True,
                    "config_digest": config.digest,
                    "engines": engines,
                    "targets": len(config.targets),
                    "schedule_timezone": "UTC",
                }
            )
            return 0 if all(engines.values()) else 1
        store = Store(config.state_dir)
        if args.command in {"run", "scan"}:
            stop = Event()
            previous = {
                sig: signal.signal(sig, lambda *_: stop.set())
                for sig in (signal.SIGINT, signal.SIGTERM)
            }
            try:
                results = run(
                    config, store, stop, args.command == "scan", getattr(args, "target", None)
                )
                if args.command == "scan":
                    emit(results)
                    return (
                        1
                        if stop.is_set() or any(r["status"] != "succeeded" for r in results)
                        else 0
                    )
                return 0
            finally:
                for sig, handler in previous.items():
                    signal.signal(sig, handler)
        if args.command == "status":
            emit({"daemon_healthy": store.healthy(), "targets": store.coverage(config)})
        elif args.command == "health":
            return 0 if store.healthy() else 1
        elif args.command == "history":
            if not 1 <= args.limit <= 10000:
                raise ValueError("--limit must be between 1 and 10000")
            emit(store.history(args.limit))
        elif args.command == "findings":
            findings = [
                f
                for f in store.list_findings()
                if (not args.overdue or f["overdue"])
                and (not args.status or f["effective_status"] == args.status)
            ]
            if args.format == "sarif":
                emit(
                    {
                        "version": "2.1.0",
                        "runs": [
                            {
                                "tool": {"driver": {"name": "guardski"}},
                                "results": [
                                    {
                                        "ruleId": f["finding"].get("rule") or f["id"],
                                        "level": f["severity"].lower(),
                                        "message": {"text": f["finding"].get("title", "")},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {
                                                        "uri": f["finding"].get("location", "")
                                                    }
                                                }
                                            }
                                        ],
                                    }
                                    for f in findings
                                ],
                            }
                        ],
                    }
                )
            elif args.format == "csv":
                import csv

                writer = csv.writer(sys.stdout)
                writer.writerow(["id", "severity", "category", "status", "title", "location"])
                for f in findings:
                    writer.writerow(
                        [
                            f["id"],
                            f["severity"],
                            f["category"],
                            f["effective_status"],
                            f["finding"].get("title", ""),
                            f["finding"].get("location", ""),
                        ]
                    )
            else:
                emit(findings)
        elif args.command == "changes":
            rows = store.list_findings()
            new = [f for f in rows if f["first_seen"] >= args.since]
            resolved = [
                f
                for f in rows
                if f["effective_status"] == "resolved" and f["last_seen"] >= args.since
            ]
            emit(
                {
                    "since": args.since,
                    "new": len(new),
                    "resolved": len(resolved),
                    "new_findings": [f["id"] for f in new],
                    "resolved_findings": [f["id"] for f in resolved],
                }
            )
        elif args.command == "triage":
            risk_until = None
            if args.risk_until:
                expiration = datetime.fromisoformat(args.risk_until.replace("Z", "+00:00"))
                if expiration.tzinfo is None:
                    raise ValueError("--risk-until requires an explicit timezone")
                risk_until = expiration.timestamp()
            store.triage(
                args.finding_id, args.status, args.actor, args.reason, args.owner, risk_until
            )
            emit({"finding_id": args.finding_id, "status": args.status, "recorded": True})
        elif args.command == "backup":
            emit(backup_mod.backup(config, args.output))
        elif args.command == "export":
            key = args.key.read_text().strip() if args.sign and args.key else None
            if args.sign and not key:
                raise ValueError("export --sign requires --key")
            emit(export_bundle(config, store, args.output.resolve(), sign_key=key))
        elif args.command == "verify-audit":
            emit({"verified": True, "audit_chain_head": store.verify_events()})
        elif args.command == "gate":
            coverage = [c for c in store.coverage(config) if c["needs_attention"]]
            findings = [
                f
                for f in store.list_findings()
                if f["effective_status"] in {"open", "in_progress"}
                and (f["severity"] in {"HIGH", "CRITICAL"} or f["overdue"])
            ]
            emit(
                {
                    "passed": not coverage and not findings,
                    "coverage_gaps": coverage,
                    "blocking_findings": findings,
                }
            )
            return 1 if coverage or findings else 0
        elif args.command == "model-probe":
            from .providers import probe as probe_model

            result = probe_model(config)
            store.event(
                "model_probe",
                {
                    "model_id": config.model.model_id,
                    "features": {
                        **result["features"],
                        "reachable": result["reachable"],
                        "configured_model_available": result["configured_model_available"],
                        "error": result["error"],
                    },
                },
            )
            emit(result)
            return 0 if result["reachable"] else 1
        elif args.command == "facts":
            if args.action == "import":
                import time as _time
                import uuid as _uuid

                from . import facts as facts_mod

                if not args.file or not args.actor:
                    raise ValueError("facts import requires a file and --actor")
                records = json.loads(Path(args.file).read_text())
                action_id = str(_uuid.uuid4())
                with store.db:
                    store.db.execute(
                        "INSERT INTO actions (id,action_id,tier,roe_id,targets_json,"
                        "parameters_json,decision,status,requested_by) "
                        "VALUES (?,?,?,?,?,?,?,?,?)",
                        (
                            action_id,
                            "operator.import",
                            "A",
                            "operator",
                            "[]",
                            "{}",
                            "ALLOW",
                            "succeeded",
                            args.actor,
                        ),
                    )
                count = 0
                for record in records:
                    fact = facts_mod.record_binding(
                        record["asset_id"],
                        record["subject"],
                        package=record.get("package", ""),
                        installed_version=record.get("installed_version", ""),
                        artifact_hash=record["artifact_hash"],
                        observed_at=_time.time(),
                        source_action_id=action_id,
                    )
                    store.record_fact(fact)
                    count += 1
                emit({"imported": count})
            else:
                emit(store.list_facts())
        elif args.command == "tasks":
            if args.action == "deny":
                if not args.task_id or not args.actor or not args.reason:
                    raise ValueError("tasks deny requires a task id, --actor, and --reason")
                with store.db:
                    store.db.execute(
                        "UPDATE scan_tasks SET state='denied', error=? WHERE id=?",
                        (args.reason, args.task_id),
                    )
                    store.event(
                        "scan_task_denied",
                        {"task_id": args.task_id, "reason_code": "operator_denied"},
                    )
                emit({"task_id": args.task_id, "state": "denied"})
            elif args.action == "expire":
                import time as _time

                cutoff = _time.time() - config.agent.task_ttl_minutes * 60
                rows = store.db.execute(
                    "SELECT id FROM scan_tasks WHERE state IN ('proposed','authorized') "
                    "AND created_at < ?",
                    (cutoff,),
                ).fetchall()
                with store.db:
                    for row in rows:
                        store.db.execute(
                            "UPDATE scan_tasks SET state='expired' WHERE id=?", (row["id"],)
                        )
                        store.event("scan_task_expired", {"task_id": row["id"]})
                emit({"expired": len(rows)})
            else:
                emit(
                    [
                        dict(row)
                        for row in store.db.execute("SELECT * FROM scan_tasks ORDER BY created_at")
                    ]
                )
        elif args.command == "abort":
            if args.clear:
                store.clear_abort()
                emit({"aborted": False, "cleared": True})
            else:
                store.request_abort(args.actor)
                emit({"aborted": True})
        elif args.command == "validate":
            import time as _time

            from .actions import CATALOG, ActionRequest
            from .actions import tier_c as tier_c_mod
            from .actions.executor import execute as execute_action
            from .actions.prove import Prover
            from .policy import authorize
            from .roe import load_roe

            row = store.db.execute("SELECT * FROM plans WHERE id=?", (args.plan,)).fetchone()
            if row is None:
                raise ValueError("Unknown plan")
            data = json.loads(row["data_json"])
            roe = load_roe(Path(config.roe.path))
            prover = Prover()
            results = []
            needs_dry_run = False
            for step in data.get("steps", []):
                action = step.get("proposed_action")
                if action == "narrative_only" or action not in CATALOG:
                    continue
                request = ActionRequest(
                    action_id=action,
                    tier=CATALOG[action]["tier"],
                    targets=tuple(step.get("targets", [])),
                    asset_ids=tuple(step.get("asset_ids", [])),
                    parameters=step.get("parameters", {}),
                    plan_id=args.plan,
                    step_ordinal=step.get("ordinal"),
                )
                tier_b = CATALOG[action]["tier"] == "B"
                tier_c = CATALOG[action]["tier"] == "C"
                needs_dry_run = needs_dry_run or tier_b or tier_c
                if args.dry_run:
                    decision = authorize(request, roe, _time.time(), max_tier=config.agent.max_tier)
                    entry = {
                        "action": action,
                        "allowed": decision.allowed,
                        "reason": decision.reason_code,
                    }
                    if tier_b:
                        if action.startswith("browser."):
                            from . import browser as browser_mod

                            entry["simulation"] = browser_mod.simulate(request)
                        elif action.startswith("web."):
                            from .actions import web as web_mod

                            entry["simulation"] = web_mod.simulate(request)
                        else:
                            entry["simulation"] = prover.simulate(request)
                    if tier_c:
                        entry["approval_token"] = tier_c_mod.approval_token(args.plan, step)
                        entry["next"] = f"approve-action {entry['approval_token']} --actor <name>"
                    results.append(entry)
                elif tier_c:
                    token = tier_c_mod.approval_token(args.plan, step)
                    results.append(
                        tier_c_mod.run_chain(
                            store,
                            config,
                            roe,
                            args.plan,
                            step,
                            token,
                            args.actor,
                        )
                    )
                else:
                    results.append(execute_action(store, config, roe, request))
            if args.dry_run:
                outcome = {"steps": results}
                if needs_dry_run:
                    digest = plans_mod.step_digest(data)
                    plans_mod.mark_dry_run(store, args.plan, digest)
                    outcome["dry_run_digest"] = digest
                    outcome["next"] = f"approve-dry-run {args.plan} --actor <name>"
                emit(outcome)
            else:
                emit(results)
        elif args.command == "investigations":
            emit(
                [
                    dict(row)
                    for row in store.db.execute(
                        "SELECT * FROM investigations WHERE status=? ORDER BY created_at",
                        (args.status,),
                    )
                ]
            )
        elif args.command == "abandon-investigation":
            import time as _time

            with store.db:
                result = store.db.execute(
                    "UPDATE investigations SET status='abandoned', resolution=?, "
                    "resolved_at=?, resolved_by=? WHERE id=?",
                    (args.reason, _time.time(), args.actor, args.investigation_id),
                )
                if result.rowcount != 1:
                    raise ValueError("Unknown investigation")
                store.event(
                    "hypothesis_abandoned",
                    {
                        "investigation_id": args.investigation_id,
                        "actor": args.actor,
                        "reason": args.reason,
                    },
                    args.actor,
                )
            emit({"investigation_id": args.investigation_id, "status": "abandoned"})
        elif args.command == "plans":
            emit(
                [
                    dict(row)
                    for row in store.db.execute(
                        "SELECT id, created_at, scope, status, context_digest FROM plans "
                        "ORDER BY created_at DESC"
                    )
                ]
            )
        elif args.command == "show-plan":
            row = store.db.execute("SELECT * FROM plans WHERE id=?", (args.plan_id,)).fetchone()
            if row is None:
                raise ValueError("Unknown plan")
            emit(
                {
                    "status": row["status"],
                    "context_digest": row["context_digest"],
                    "plan": json.loads(row["data_json"]),
                }
            )
        elif args.command == "show-context":
            row = store.db.execute(
                "SELECT bundle_json, prompt_json FROM plans WHERE id=?", (args.plan_id,)
            ).fetchone()
            if row is None:
                raise ValueError("Unknown plan")
            emit({"bundle": json.loads(row["bundle_json"]), "prompt": row["prompt_json"]})
        elif args.command in ("plan", "discover"):
            if not config.agent.reasoning_enabled:
                raise ValueError("reasoning_enabled must be true to plan or discover")
            provider = build_provider(config, store)
            if args.command == "discover":
                emit(
                    run_cycle(
                        store, config, provider, scope=args.scope or "all", dry_run=args.dry_run
                    )
                )
            else:
                emit(generate_plan(store, config, provider, scope=args.scope or "all"))
        elif args.command == "intel":
            if args.action == "status":
                emit(intel_mod.status(store))
            elif args.action == "fetch":
                if not args.kind or not args.url or not args.output:
                    raise ValueError("intel fetch requires --kind, --url, and --output")
                emit(intel_mod.fetch(args.kind, args.url, args.output, args.sha256))
            else:
                if not args.file or not args.kind or not args.actor:
                    raise ValueError("intel import requires a file, --kind, and --actor")
                emit(intel_mod.import_feed(store, config, Path(args.file), args.kind, args.actor))
        elif args.command == "ingest":
            if args.format == "dependabot":
                emit(
                    ingest_mod.import_dependabot(
                        store, config, Path(args.file), args.target, args.actor
                    )
                )
            else:
                emit(
                    ingest_mod.import_sarif(store, config, Path(args.file), args.target, args.actor)
                )
        elif args.command == "approve-plan":
            ttl = int(args.valid_for) if args.valid_for else config.agent.plan_ttl_hours
            signature = args.signature.read_text().strip() if args.signature else None
            emit(
                plans_mod.approve(
                    store,
                    args.plan_id,
                    args.actor,
                    ttl_hours=ttl,
                    config=config,
                    signature=signature,
                )
            )
        elif args.command == "reject-plan":
            emit(plans_mod.reject(store, args.plan_id, args.actor, args.reason))
        elif args.command == "revalidate-plan":
            emit(
                plans_mod.revalidate(
                    store,
                    args.plan_id,
                    args.actor,
                    ttl_hours=config.agent.plan_ttl_hours,
                    max_auto_extend_hours=config.agent.max_auto_extend_hours,
                )
            )
        elif args.command == "approve-dry-run":
            signature = args.signature.read_text().strip() if args.signature else None
            emit(
                plans_mod.approve_dry_run(
                    store, args.plan_id, args.actor, config=config, signature=signature
                )
            )
        elif args.command == "approve-action":
            from .actions import tier_c as tier_c_mod

            signature = args.signature.read_text().strip() if args.signature else None
            ttl = args.valid_for if args.valid_for else config.agent.plan_ttl_hours
            emit(
                tier_c_mod.approve_action(
                    store,
                    args.token,
                    args.actor,
                    ttl_hours=ttl,
                    config=config,
                    signature=signature,
                )
            )
        elif args.command == "roe":
            parsed = roe_mod.load_roe(Path(args.file))
            emit(
                {
                    "roe_id": parsed.id,
                    "max_tier": parsed.max_tier,
                    "discovery": parsed.discovery,
                    "digest": parsed.digest,
                }
            )
        elif args.command == "credential":
            if args.action == "list":
                emit(credentials_mod.list_credentials(store))
            elif args.action == "add":
                if not args.kind or not args.scope or not args.actor or not args.ref:
                    raise ValueError("credential add requires --kind, --scope, --ref, and --actor")
                credentials_mod.add_credential(
                    store,
                    args.credential_id,
                    args.kind,
                    args.scope,
                    args.actor,
                    args.ref,
                    config=config,
                    signature=args.signature.read_text().strip() if args.signature else None,
                )
                emit({"added": args.credential_id})
            else:
                credentials_mod.revoke_credential(
                    store,
                    args.credential_id,
                    args.actor,
                    config=config,
                    signature=args.signature.read_text().strip() if args.signature else None,
                )
                emit({"revoked": args.credential_id})
        elif args.command == "session":
            if args.session_action == "capture":
                from . import browser as browser_mod

                output = args.output.expanduser().resolve()
                captured = browser_mod.capture_session(
                    args.url,
                    output,
                    args.scope,
                    allow_private=args.allow_private,
                    timeout_seconds=int(args.timeout),
                    wait_seconds=args.wait_seconds,
                )
                if args.credential:
                    if not args.actor:
                        raise ValueError("session capture --credential requires --actor")
                    credentials_mod.add_credential(
                        store,
                        args.credential,
                        "web_session",
                        args.scope,
                        args.actor,
                        f"file:{output}",
                        config=config,
                        signature=args.signature.read_text().strip() if args.signature else None,
                    )
                    captured["credential"] = args.credential
                emit(captured)
            elif args.session_action == "diff":
                urls = [line.strip() for line in args.urls.read_text(encoding="utf-8").splitlines()]
                report = sessions_mod.compare_sessions(
                    store,
                    config,
                    args.baseline,
                    args.candidate,
                    urls,
                    allow_private=args.allow_private,
                    timeout=args.timeout,
                    delay=args.delay,
                    keep_query=args.keep_query,
                )
                paths = sessions_mod.write_diff(report, args.output)
                emit({"summary": report["summary"], "urls": report["urls"], **paths})
                return 1 if report["summary"].get("candidate_more_access") else 0
            text = credentials_mod.resolve_credential(store, config, args.credential)
            material = sessions_mod.parse_material(text)
            scope = credentials_mod.metadata(store).get(args.credential, {}).get("scope", [])
            if args.session_action == "check":
                emit(
                    {
                        "format": material.source_format,
                        "headers": sorted(material.headers),
                        "cookies": [
                            {
                                "name": cookie.name,
                                "domain": cookie.domain,
                                "path": cookie.path,
                                "secure": cookie.secure,
                                "expires": cookie.expires,
                            }
                            for cookie in material.cookies
                        ],
                        "scope": scope,
                    }
                )
            else:
                headers = sessions_mod.headers_for_url(
                    material, args.url, scope, allow_private=args.allow_private
                )
                view = headers if args.show_values else {name: "<redacted>" for name in headers}
                emit({"url": args.url, "headers": view})
        elif args.command == "report":
            emit(compliance_mod.write_report(store, config, args.framework, args.output))
        elif args.command == "sbom":
            emit(sbom_mod.write(store, args.output, args.asset))
        elif args.command == "topology":
            emit(topology_mod.measure(store, config, args.actor))
        elif args.command == "eval":
            emit(eval_mod.run(config))
        elif args.command == "assets":
            emit(cmdb_mod.import_assets(store, args.file, args.actor))
        elif args.command == "identity":
            emit(identity_mod.import_identities(store, args.file, args.actor))
        elif args.command == "metrics":
            emit(metrics_mod.report(store, config, since=args.since))
        return 0
    except Exception as exc:
        print(f"guardski: {exc}", file=sys.stderr)
        return 2
    finally:
        if store:
            store.close()
