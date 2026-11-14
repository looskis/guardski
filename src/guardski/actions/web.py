"""Bounded HTTP exploit modules for authorized testing.

Every module here proves a class of injection without extracting data, modifying state, or
following redirects. Payloads are fixed in code (never model-supplied), responses are capped
and hashed, and only booleans/signatures/hashes reach the store. A proof is a *difference*
(1=1 vs 1=2) or a *canary observation*, never a dump of target data.
"""

from __future__ import annotations

import hashlib
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass

from .. import sessions

MAX_BODY = 1_048_576
USER_AGENT = "Guardski-Proof/0.1 (authorized testing)"

SQL_ERROR_SIGNATURES = {
    "mysql": (
        "sql syntax",
        "mysql_fetch",
        "you have an error in your sql syntax",
        "warning: mysql",
    ),
    "postgresql": (
        "postgresql",
        "pg_query",
        "syntax error at or near",
        "unterminated quoted string",
    ),
    "mssql": (
        "microsoft odbc",
        "unclosed quotation mark",
        "sqlserver jdbc",
        "incorrect syntax near",
    ),
    "oracle": ("ora-", "oracle error", "quoted string not properly terminated"),
    "sqlite": ("sqlite", "sqlite3", "sqlite error"),
}


class WebProofError(ValueError):
    pass


@dataclass(frozen=True)
class Response:
    status: int | None
    headers: dict
    body: bytes
    error: str = ""

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    @property
    def body_sha256(self) -> str:
        return hashlib.sha256(self.body).hexdigest()

    @property
    def length(self) -> int:
        return len(self.body)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())


def _request(url: str, timeout: float = 10.0, headers: dict | None = None) -> Response:
    request = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/json,text/plain,*/*;q=0.5",
            "Accept-Encoding": "identity",
            **(headers or {}),
        },
    )
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            body = response.read(MAX_BODY + 1)[:MAX_BODY]
            return Response(response.status, dict(response.headers), body)
    except urllib.error.HTTPError as exc:
        body = exc.read(MAX_BODY + 1)[:MAX_BODY]
        return Response(exc.code, dict(exc.headers or {}), body)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return Response(None, {}, b"", f"{type(exc).__name__}: {exc}"[:200])


def _param(request, name: str, default: str = "") -> str:
    value = request.parameters.get(name, default)
    return str(value)


def _url(request) -> str:
    return _param(request, "url")


def _with_param(url: str, param: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    query = [
        (key, item)
        for key, item in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        if key != param
    ]
    query.append((param, value))
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(query), "")
    )


def authorize_url(url: str, request) -> None:
    """The URL must land inside the targets the policy engine already approved."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise WebProofError("URL must be an absolute HTTP(S) URL")
    if not sessions.host_in_scope(parts.hostname, list(request.targets)):
        raise WebProofError(f"{parts.hostname} is outside the authorized targets")
    blocked = sessions.destination_block_reason(parts.hostname)
    if blocked:
        raise WebProofError(f"refusing {parts.hostname}: {blocked}")


def _redact_location(value: str) -> str:
    parts = urllib.parse.urlsplit(value)
    query = "&".join(
        f"{key}=<redacted>" for key in (item.split("=", 1)[0] for item in parts.query.split("&"))
    )
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


def sqli_error(request) -> dict:
    """Send benign quote/comment payloads and match DB error signatures."""
    url = _url(request)
    authorize_url(url, request)
    param = _param(request, "param", "q")
    value = _param(request, "value", "1")
    timeout = float(_param(request, "timeout", "10"))
    payloads = ("'", '"', "')", "'--", "\\'")
    last_status = None
    for index, payload in enumerate(payloads):
        response = _request(_with_param(url, param, value + payload), timeout)
        last_status = response.status
        lowered = response.text.lower()
        for name, needles in SQL_ERROR_SIGNATURES.items():
            if any(needle in lowered for needle in needles):
                return {
                    "module": "sqli_error",
                    "injectable": True,
                    "signature": name,
                    "status": response.status,
                    "body_sha256": response.body_sha256,
                    "payload_index": index,
                    "requests": index + 1,
                }
    return {
        "module": "sqli_error",
        "injectable": False,
        "signature": "",
        "status": last_status,
        "requests": len(payloads),
    }


def sqli_boolean(request) -> dict:
    """Prove injection by a stable 1=1 vs 1=2 response difference; extract nothing."""
    url = _url(request)
    authorize_url(url, request)
    param = _param(request, "param", "q")
    value = _param(request, "value", "1")
    timeout = float(_param(request, "timeout", "10"))
    rounds = max(1, min(int(_param(request, "rounds", "3")), 5))
    true_payload = value + "' AND '1'='1"
    false_payload = value + "' AND '1'='2"
    matches = 0
    differences = 0
    statuses = set()
    for _ in range(rounds):
        baseline = _request(_with_param(url, param, value), timeout)
        true = _request(_with_param(url, param, true_payload), timeout)
        false = _request(_with_param(url, param, false_payload), timeout)
        statuses.update({baseline.status, true.status, false.status})
        if true.body_sha256 == baseline.body_sha256:
            matches += 1
        if false.body_sha256 != true.body_sha256:
            differences += 1
    injectable = matches >= 2 and differences >= 2 and len(statuses) == 1
    return {
        "module": "sqli_boolean",
        "injectable": injectable,
        "rounds": rounds,
        "true_matches_baseline": matches,
        "false_differs": differences,
        "status": next(iter(statuses)) if len(statuses) == 1 else None,
        "requests": rounds * 3,
    }


def open_redirect(request) -> dict:
    """Send a non-resolving canary destination and look only at the Location header."""
    url = _url(request)
    authorize_url(url, request)
    param = _param(request, "param", "next")
    timeout = float(_param(request, "timeout", "10"))
    token = uuid.uuid4().hex
    canary = f"https://guardski-canary.invalid/{token}"
    response = _request(_with_param(url, param, canary), timeout)
    location = response.headers.get("Location", "") or response.headers.get("location", "")
    injectable = response.status in (301, 302, 303, 307, 308) and (
        token in location or "guardski-canary.invalid" in location
    )
    return {
        "module": "open_redirect",
        "injectable": injectable,
        "status": response.status,
        "location": _redact_location(location),
        "body_sha256": response.body_sha256,
    }


def xss_reflect(request) -> dict:
    """Report whether a marker is reflected raw (a lead, not proof of execution)."""
    url = _url(request)
    authorize_url(url, request)
    param = _param(request, "param", "q")
    timeout = float(_param(request, "timeout", "10"))
    token = f"guardski-{uuid.uuid4().hex}"
    marker = token + "<\"'"
    response = _request(_with_param(url, param, marker), timeout)
    body = response.text
    raw = marker in body
    encoded = token in body and not raw
    return {
        "module": "xss_reflect",
        "reflected": raw or encoded,
        "raw": raw,
        "encoded": encoded,
        "status": response.status,
        "body_sha256": response.body_sha256,
    }


def simulate(request) -> dict:
    """Dry-run description; sends no request (SPEC §6)."""
    plans = {
        "web.sqli_error": "send fixed quote/comment payloads and match DB error signatures",
        "web.sqli_boolean": "compare 1=1 and 1=2 responses for a stable difference",
        "web.open_redirect": "send a non-resolving canary destination and inspect Location",
        "web.xss_reflect": "send a marker and check whether it is reflected raw",
    }
    return {
        "action_id": request.action_id,
        "would": plans.get(request.action_id, "unknown web action"),
        "targets": list(request.targets),
        "parameter_keys": sorted(request.parameters),
        "network": True,
        "cleanup_required": False,
    }
