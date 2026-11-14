"""Operator-provided web sessions for authorized authenticated testing.

Guardski never creates accounts, accepts terms, or obtains sessions on its own.
An operator logs in with their own account, exports the session material, stores
it in a 0600 file, and registers only a reference. This module parses that
material, enforces the registered scope/cookie rules, and compares two sessions
against an explicit URL list.

The comparison is GET-only and stores status/length/hash, never response bodies.
It is an authorization-differential check, not an exploit: it observes whether a
lower-privilege session receives content that a higher-privilege session also
receives, and leaves verification to a human.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from . import credentials as credentials_mod

MAX_MATERIAL_BYTES = 262_144
MAX_RESPONSE_BYTES = 1_048_576
MAX_HEADER_VALUE = 8192
DEFAULT_DELAY = 0.5

_BLOCKED_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "content-type",
        "connection",
        "transfer-encoding",
        "upgrade",
        "te",
        "trailer",
        "proxy-authorization",
    }
)
_METADATA_HOSTS = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.google.internal.",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


class SessionError(ValueError):
    pass


@dataclass(frozen=True)
class Cookie:
    name: str
    value: str
    domain: str = ""
    path: str = "/"
    secure: bool = False
    expires: float | None = None


@dataclass
class SessionMaterial:
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[Cookie] = field(default_factory=list)
    source_format: str = ""

    def cookie_names(self) -> list[str]:
        return [cookie.name for cookie in self.cookies]


@dataclass
class DiffResult:
    url: str
    baseline_status: int | None = None
    candidate_status: int | None = None
    baseline_length: int = 0
    candidate_length: int = 0
    baseline_hash: str = ""
    candidate_hash: str = ""
    baseline_type: str = ""
    candidate_type: str = ""
    verdict: str = ""
    detail: str = ""
    baseline_error: str = ""
    candidate_error: str = ""


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def _header_name(value: str) -> str:
    name = value.strip()
    if not _TOKEN.match(name) or name.lower() in _BLOCKED_HEADERS:
        raise SessionError(f"Refusing unsafe header name: {value!r}")
    return name


def _header_value(value: object) -> str:
    text = str(value)
    if "\r" in text or "\n" in text:
        raise SessionError("Header values must not contain CR/LF")
    if len(text) > MAX_HEADER_VALUE:
        raise SessionError("Header value is too long")
    return text


def parse_material(text: str) -> SessionMaterial:
    if len(text.encode("utf-8", "replace")) > MAX_MATERIAL_BYTES:
        raise SessionError("Session material is too large")
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return _parse_json(text)
    if stripped.startswith("# Netscape HTTP Cookie File") or "\t" in text:
        return _parse_netscape(text)
    return _parse_headers(text)


def _parse_json(text: str) -> SessionMaterial:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SessionError(f"Invalid session JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise SessionError("Session JSON must be an object")
    headers: dict[str, str] = {}
    for key, value in (data.get("headers") or {}).items():
        headers[_header_name(str(key))] = _header_value(value)
    cookies: list[Cookie] = []
    for item in data.get("cookies") or []:
        if not isinstance(item, dict) or "name" not in item:
            raise SessionError("Each cookie needs a name")
        name = str(item["name"])
        if not _TOKEN.match(name):
            raise SessionError(f"Invalid cookie name: {name!r}")
        expires = item.get("expires")
        if isinstance(expires, str):
            try:
                expires = float(expires)
            except ValueError:
                expires = None
        cookies.append(
            Cookie(
                name=name,
                value=_header_value(item.get("value", "")),
                domain=str(item.get("domain", "")).lstrip(".").lower(),
                path=str(item.get("path", "/")) or "/",
                secure=bool(item.get("secure", False)),
                expires=float(expires) if isinstance(expires, (int, float)) and expires else None,
            )
        )
    return SessionMaterial(headers=headers, cookies=cookies, source_format="json")


def _parse_netscape(text: str) -> SessionMaterial:
    cookies: list[Cookie] = []
    for line in text.splitlines():
        raw = line.strip("\r\n")
        if raw.startswith("#HttpOnly_"):
            raw = raw[len("#HttpOnly_") :]
        elif not raw or raw.startswith("#"):
            continue
        parts = raw.split("\t")
        if len(parts) != 7:
            raise SessionError("Cookie jar lines need 7 tab-separated fields")
        domain, _include_subdomains, path, secure, expires, name, value = parts
        if not _TOKEN.match(name):
            raise SessionError(f"Invalid cookie name: {name!r}")
        try:
            expiry = float(expires)
        except ValueError:
            expiry = None
        cookies.append(
            Cookie(
                name=name,
                value=_header_value(value),
                domain=domain.lstrip(".").lower(),
                path=path or "/",
                secure=secure.upper() == "TRUE",
                expires=expiry if expiry and expiry > 0 else None,
            )
        )
    return SessionMaterial(cookies=cookies, source_format="netscape")


def _parse_headers(text: str) -> SessionMaterial:
    headers: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if ":" not in line:
            raise SessionError("Header lines must be `Name: value`")
        name, value = line.split(":", 1)
        headers[_header_name(name)] = _header_value(value.strip())
    if not headers:
        raise SessionError("No headers or cookies found in session material")
    return SessionMaterial(headers=headers, source_format="headers")


# ---------------------------------------------------------------------------
# Scope
# ---------------------------------------------------------------------------


def host_in_scope(host: str, scope: list[str]) -> bool:
    host = host.lower().rstrip(".")
    if not host:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    for entry in scope:
        value = str(entry).strip().lower()
        if not value:
            continue
        if address is not None:
            try:
                if address in ipaddress.ip_network(value, strict=False):
                    return True
            except ValueError:
                continue
            continue
        try:
            ipaddress.ip_network(value, strict=False)
            continue
        except ValueError:
            pass
        candidate = urllib.parse.urlsplit(value).hostname if "://" in value else value
        candidate = (candidate or "").lstrip("*.").rstrip(".")
        if candidate and (host == candidate or host.endswith("." + candidate)):
            return True
    return False


def destination_block_reason(host: str) -> str:
    """Return why a host is never a legal destination, or an empty string."""
    if host in _METADATA_HOSTS:
        return "metadata host"
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return "cannot resolve host"
    for info in infos:
        try:
            address = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if address.is_link_local or address.is_multicast or address.is_unspecified:
            return f"blocked address {address}"
        if address in ipaddress.ip_network("169.254.169.254/32"):
            return "metadata address"
    return ""


_blocked_destination = destination_block_reason


def headers_for_url(
    material: SessionMaterial,
    url: str,
    scope: list[str],
    *,
    allow_private: bool = False,
    now: float | None = None,
) -> dict[str, str]:
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    if not host:
        raise SessionError("URL has no hostname")
    if not host_in_scope(host, scope):
        raise SessionError(f"{host} is outside the credential scope")
    blocked = _blocked_destination(host)
    if blocked:
        raise SessionError(f"Refusing {host}: {blocked}")
    if not allow_private:
        for info in socket.getaddrinfo(host, None):
            address = ipaddress.ip_address(info[4][0])
            if address.is_private or address.is_loopback:
                raise SessionError(
                    f"Refusing private address {address}; use --allow-private for an owned lab"
                )
    now = time.time() if now is None else now
    headers = dict(material.headers)
    relevant = []
    for cookie in material.cookies:
        if cookie.expires is not None and cookie.expires <= now:
            continue
        if cookie.secure and parts.scheme != "https":
            continue
        domain = cookie.domain.lstrip(".")
        if not domain or domain.count(".") < 1:
            continue
        if not (host == domain or host.endswith("." + domain)):
            continue
        if not (parts.path or "/").startswith(cookie.path or "/"):
            continue
        relevant.append(f"{cookie.name}={cookie.value}")
    if relevant:
        existing = headers.get("Cookie")
        combined = "; ".join(relevant)
        headers["Cookie"] = f"{existing}; {combined}" if existing else combined
    return headers


# ---------------------------------------------------------------------------
# Differential check
# ---------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())


def _redact_url(url: str, keep_query: bool = False) -> str:
    parts = urllib.parse.urlsplit(url)
    query = parts.query
    if query and not keep_query:
        query = "&".join(
            f"{key}=<redacted>" for key in (item.split("=", 1)[0] for item in query.split("&"))
        )
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


def _get(url: str, headers: dict[str, str], timeout: float, delay: float) -> dict:
    request = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": "Guardski-SessionDiff/0.1 (authorized testing)",
            "Accept": "text/html,application/json,text/plain,*/*;q=0.5",
            "Accept-Encoding": "identity",
            **headers,
        },
    )
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)[:MAX_RESPONSE_BYTES]
            return {
                "status": response.status,
                "type": response.headers.get("Content-Type", ""),
                "body": body,
                "length": len(body),
                "hash": hashlib.sha256(body).hexdigest(),
            }
    except urllib.error.HTTPError as exc:
        body = exc.read(MAX_RESPONSE_BYTES + 1)[:MAX_RESPONSE_BYTES]
        return {
            "status": exc.code,
            "type": exc.headers.get("Content-Type", "") if exc.headers else "",
            "body": body,
            "length": len(body),
            "hash": hashlib.sha256(body).hexdigest(),
        }
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}
    finally:
        time.sleep(delay)


def _verdict(baseline: dict, candidate: dict) -> tuple[str, str]:
    if baseline.get("error") or candidate.get("error"):
        return "error", baseline.get("error") or candidate.get("error", "")
    low = baseline.get("status", 0)
    high = candidate.get("status", 0)
    if high in (200, 201, 202, 204, 206) and low in (401, 403):
        return "candidate_more_access", f"baseline {low} vs candidate {high}"
    if low in (200, 201, 202, 204, 206) and high in (401, 403):
        return "candidate_less_access", f"baseline {low} vs candidate {high}"
    if low in (200, 201, 202, 204, 206) and high in (200, 201, 202, 204, 206):
        if baseline.get("hash") != candidate.get("hash"):
            return "content_differs", "both 2xx but body hashes differ"
        return "same", "both 2xx and identical body hash"
    return "no_difference", f"baseline {low} vs candidate {high}"


def compare_sessions(
    store,
    config,
    baseline_id: str,
    candidate_id: str,
    urls: list[str],
    *,
    allow_private: bool = False,
    timeout: float = 15.0,
    delay: float = DEFAULT_DELAY,
    keep_query: bool = False,
) -> dict:
    baseline_text = credentials_mod.resolve_credential(store, config, baseline_id)
    candidate_text = credentials_mod.resolve_credential(store, config, candidate_id)
    baseline = parse_material(baseline_text)
    candidate = parse_material(candidate_text)
    baseline_scope = credentials_mod.metadata(store).get(baseline_id, {}).get("scope", [])
    candidate_scope = credentials_mod.metadata(store).get(candidate_id, {}).get("scope", [])
    if not baseline_scope or not candidate_scope:
        raise SessionError("Both sessions need a registered scope")

    results: list[DiffResult] = []
    for url in urls:
        url = url.strip()
        if not url or url.startswith("#"):
            continue
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            results.append(
                DiffResult(
                    url=_redact_url(url, keep_query), verdict="skipped", detail="unsupported URL"
                )
            )
            continue
        try:
            b_headers = headers_for_url(baseline, url, baseline_scope, allow_private=allow_private)
            c_headers = headers_for_url(
                candidate, url, candidate_scope, allow_private=allow_private
            )
        except SessionError as exc:
            results.append(
                DiffResult(url=_redact_url(url, keep_query), verdict="skipped", detail=str(exc))
            )
            continue
        b = _get(url, b_headers, timeout, delay)
        c = _get(url, c_headers, timeout, delay)
        verdict, detail = _verdict(b, c)
        results.append(
            DiffResult(
                url=_redact_url(url, keep_query),
                baseline_status=b.get("status"),
                candidate_status=c.get("status"),
                baseline_length=b.get("length", 0),
                candidate_length=c.get("length", 0),
                baseline_hash=b.get("hash", ""),
                candidate_hash=c.get("hash", ""),
                baseline_type=b.get("type", ""),
                candidate_type=c.get("type", ""),
                verdict=verdict,
                detail=detail,
                baseline_error=b.get("error", ""),
                candidate_error=c.get("error", ""),
            )
        )
    summary: dict[str, int] = {}
    for result in results:
        summary[result.verdict] = summary.get(result.verdict, 0) + 1
    return {
        "baseline": baseline_id,
        "candidate": candidate_id,
        "checked_at": datetime.now(UTC).isoformat(),
        "urls": len(results),
        "summary": summary,
        "results": [result.__dict__ for result in results],
        "note": (
            "GET-only; bodies are hashed and discarded. "
            "Verify every candidate_more_access manually."
        ),
    }


def render_diff(report: dict) -> str:
    lines = [
        "# Authorization differential check",
        "",
        f"Baseline: `{report['baseline']}` · Candidate: `{report['candidate']}`",
        f"Checked: {report['checked_at']} · URLs: {report['urls']}",
        "",
        "GET-only. Response bodies were hashed and discarded. No accounts were created and no",
        "data was modified. `candidate_more_access` is a lead, not a confirmed vulnerability.",
        "",
        "| URL | Baseline | Candidate | Verdict | Detail |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in report["results"]:
        lines.append(
            f"| `{row['url']}` | {row['baseline_status'] or row['baseline_error'] or '—'} | "
            f"{row['candidate_status'] or row['candidate_error'] or '—'} | "
            f"`{row['verdict']}` | {row['detail']} |"
        )
    lines += ["", "## Summary", "", "| Verdict | Count |", "| --- | --- |"]
    for verdict, count in sorted(report["summary"].items()):
        lines.append(f"| `{verdict}` | {count} |")
    lines.append("")
    return "\n".join(lines)


def write_diff(report: dict, output: Path) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    payload = output / "diff.json"
    markdown = output / "diff.md"
    payload.write_text(json.dumps(report, indent=2), encoding="utf-8")
    markdown.write_text(render_diff(report), encoding="utf-8")
    return {
        "json": str(payload),
        "markdown": str(markdown),
        "sha256": hashlib.sha256(markdown.read_bytes()).hexdigest(),
    }
