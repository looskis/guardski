"""Scoped browser execution for authorized application testing.

The browser is a transport, not a license. Every navigation and subresource goes through
the same scope guard as the HTTP session tool: scheme, host, CIDR, and metadata/private
checks. Response DOM is hashed and discarded; console text is capped and redacted. Guardski
does not read a user's browser profile, create accounts, solve MFA, or export real cookies
from a target. An operator logs in manually in a launched browser and Guardski saves the
resulting `storage_state` to a `0600` file, exactly like the HTTP session workflow.

Playwright is optional (`guardski[browser]`); the module raises a clear error when the
package is absent. Nothing is downloaded at runtime.
"""

from __future__ import annotations

import hashlib
import importlib.util
import ipaddress
import json
import os
import socket
import sys
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from . import sessions
from .redact import redact_text

MAX_CONSOLE_MESSAGES = 50
MAX_TEXT = 500
XSS_TITLE_PREFIX = "GUARDSKI-XSS-"


class BrowserError(RuntimeError):
    pass


class BrowserUnavailable(BrowserError):
    pass


class BrowserScopeError(BrowserError):
    pass


def available() -> bool:
    return importlib.util.find_spec("playwright") is not None


def _require() -> None:
    if not available():
        raise BrowserUnavailable(
            "the browser engine needs Playwright: uv sync --extra browser && "
            "playwright install chromium"
        )


@dataclass(frozen=True)
class Scope:
    entries: tuple[str, ...]
    allow_private: bool = False


def check_url(url: str, scope: Scope) -> str:
    """Raise unless `url` is an authorized, non-metadata HTTP(S) destination."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise BrowserScopeError(f"unsupported scheme: {parts.scheme or '(none)'}")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise BrowserScopeError("URL has no hostname")
    if not sessions.host_in_scope(host, list(scope.entries)):
        raise BrowserScopeError(f"{host} is outside the registered scope")
    blocked = sessions.destination_block_reason(host)
    if blocked:
        raise BrowserScopeError(f"refusing {host}: {blocked}")
    if not scope.allow_private:
        try:
            infos = socket.getaddrinfo(host, None)
        except socket.gaierror as exc:
            raise BrowserScopeError(f"cannot resolve {host}") from exc
        for info in infos:
            address = ipaddress.ip_address(info[4][0])
            if address.is_private or address.is_loopback:
                raise BrowserScopeError(
                    f"refusing private address {address}; register it or allow private explicitly"
                )
    return host


def storage_state_from_material(material: sessions.SessionMaterial) -> dict:
    """Convert parsed session material into Playwright storage-state cookies."""
    cookies = []
    for cookie in material.cookies:
        cookies.append(
            {
                "name": cookie.name,
                "value": cookie.value,
                "domain": cookie.domain or "",
                "path": cookie.path or "/",
                "expires": cookie.expires if cookie.expires is not None else -1,
                "httpOnly": False,
                "secure": bool(cookie.secure),
                "sameSite": "Lax",
            }
        )
    return {"cookies": cookies, "origins": []}


def replay_headers(material: sessions.SessionMaterial) -> dict:
    """Headers worth replaying. Cookies are carried by the browser context, not here."""
    return {name: value for name, value in material.headers.items() if name.lower() != "cookie"}


def _console_entry(kind: str, text: str) -> dict:
    clean, _ = redact_text(str(text)[:MAX_TEXT])
    return {"type": kind, "text": clean}


def _snapshot_hash(dom: str) -> tuple[str, int]:
    body = dom.encode("utf-8", "replace")
    return hashlib.sha256(body).hexdigest(), len(body)


@dataclass
class Snapshot:
    status: int | None
    final_url: str
    title: str
    dom_sha256: str
    dom_bytes: int
    console: list[dict]
    network: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "final_url": self.final_url,
            "title": self.title,
            "dom_sha256": self.dom_sha256,
            "dom_bytes": self.dom_bytes,
            "console": self.console,
            "network": self.network or [],
        }


SINK_PATTERNS = {
    "innerHTML": r"\.innerHTML\s*=",
    "outerHTML": r"\.outerHTML\s*=",
    "document_write": r"document\.write\s*\(",
    "eval": r"\beval\s*\(",
    "new_function": r"new\s+Function\s*\(",
    "set_timeout_string": r"setTimeout\s*\(\s*['\"]",
    "location_sink": r"(?:location\.(?:href|assign|replace)\s*=|window\.open\s*\()",
    "post_message": r"postMessage\s*\(",
    "react_dangerously_set": r"dangerouslySetInnerHTML",
}


def _sink_inventory(dom: str) -> list[dict]:
    import re

    found = []
    for name, pattern in SINK_PATTERNS.items():
        count = len(re.findall(pattern, dom))
        if count:
            found.append({"sink": name, "count": count})
    return sorted(found, key=lambda item: item["sink"])


class BrowserEngine:
    """A Playwright Chromium session whose every request is scope-checked."""

    def __init__(
        self,
        scope: Scope,
        *,
        headless: bool = True,
        timeout_seconds: int = 20,
        max_console: int = MAX_CONSOLE_MESSAGES,
    ) -> None:
        _require()
        self.scope = scope
        self.headless = headless
        self.timeout = timeout_seconds
        self.max_console = max_console
        self._playwright = None
        self._browser = None

    def __enter__(self):
        from playwright.sync_api import sync_playwright

        self._playwright = sync_playwright().start()
        self._browser = self._playwright.chromium.launch(headless=self.headless)
        return self

    def __exit__(self, *exc):
        if self._browser is not None:
            self._browser.close()
        if self._playwright is not None:
            self._playwright.stop()
        return False

    def _route(self, route, request):
        try:
            check_url(request.url, self.scope)
        except BrowserScopeError:
            route.abort()
        else:
            route.continue_()

    def context(self, material: sessions.SessionMaterial | None = None):
        options: dict = {"extra_http_headers": {}}
        if material is not None:
            options["storage_state"] = storage_state_from_material(material)
            options["extra_http_headers"] = replay_headers(material)
        context = self._browser.new_context(**options)
        context.route("**/*", self._route)
        context.set_default_timeout(self.timeout * 1000)
        return context

    def _render(self, page, url: str, capture_network: bool = False) -> Snapshot:
        console: list[dict] = []
        network: list[dict] = []

        def record(kind):
            def handler(message):
                if len(console) < self.max_console:
                    text = getattr(message, "text", None) or str(message)
                    console.append(_console_entry(kind, text))

            return handler

        if capture_network:

            def on_response(response):
                if len(network) >= 200:
                    return
                try:
                    request = response.request
                    network.append(
                        {
                            "method": request.method,
                            "url": _redact_query(response.url),
                            "status": response.status,
                            "type": request.resource_type,
                        }
                    )
                except Exception:  # noqa: BLE001 - a missing response is not a failure
                    return

            page.on("response", on_response)
        page.on("console", record("console"))
        page.on("pageerror", record("pageerror"))
        response = page.goto(url, wait_until="domcontentloaded")
        page.wait_for_timeout(250)
        dom = page.content()
        digest, size = _snapshot_hash(dom)
        title, _ = redact_text(page.title())
        return Snapshot(
            status=response.status if response is not None else None,
            final_url=page.url,
            title=title,
            dom_sha256=digest,
            dom_bytes=size,
            console=console,
            network=network,
        )

    def navigate(
        self,
        url: str,
        material: sessions.SessionMaterial | None = None,
        capture_network: bool = False,
    ) -> Snapshot:
        check_url(url, self.scope)
        context = self.context(material)
        try:
            page = context.new_page()
            return self._render(page, url, capture_network)
        finally:
            context.close()

    def dom_sinks(self, url: str, material: sessions.SessionMaterial | None = None) -> dict:
        """Inventory dangerous DOM sinks and script sources; never returns code."""
        check_url(url, self.scope)
        context = self.context(material)
        try:
            page = context.new_page()
            snapshot = self._render(page, url)
            dom = page.content()
            sources = page.eval_on_selector_all("script[src]", "ss => ss.map(s => s.src)")
            scripts = [_redact_query(str(src)) for src in sources][:50]
            return {**snapshot.to_dict(), "sinks": _sink_inventory(dom), "scripts": scripts}
        finally:
            context.close()

    def form_inventory(self, url: str, material: sessions.SessionMaterial | None = None) -> dict:
        """List forms and their fields without submitting anything."""
        check_url(url, self.scope)
        context = self.context(material)
        try:
            page = context.new_page()
            snapshot = self._render(page, url)
            forms = page.eval_on_selector_all("form", FORM_SCRIPT)
            return {**snapshot.to_dict(), "forms": _cap_forms(forms)}
        finally:
            context.close()

    def crawl(
        self,
        url: str,
        material: sessions.SessionMaterial | None = None,
        *,
        max_pages: int = 10,
        max_depth: int = 1,
        same_origin: bool = True,
        capture_network: bool = False,
        exclude: tuple[str, ...] = (),
    ) -> list[dict]:
        """Bounded, GET-only, in-scope crawl. Every link is re-checked before loading."""
        check_url(url, self.scope)
        max_pages = min(max(int(max_pages), 1), 50)
        max_depth = min(max(int(max_depth), 0), 3)
        origin = urllib.parse.urlsplit(url).netloc
        blocked = tuple(item.lower() for item in exclude if item)
        queue: list[tuple[str, int]] = [(url, 0)]
        seen: set[str] = set()
        pages: list[dict] = []
        context = self.context(material)
        try:
            while queue and len(pages) < max_pages:
                current, depth = queue.pop(0)
                if current in seen:
                    continue
                seen.add(current)
                if any(token in current.lower() for token in blocked):
                    continue
                try:
                    check_url(current, self.scope)
                except BrowserScopeError:
                    continue
                page = context.new_page()
                try:
                    snapshot = self._render(page, current, capture_network)
                    pages.append(
                        {
                            **snapshot.to_dict(),
                            "url": _redact_query(current),
                            "depth": depth,
                        }
                    )
                    if depth < max_depth:
                        hrefs = page.eval_on_selector_all("a[href]", "as => as.map(a => a.href)")
                        for href in hrefs:
                            href = str(href).split("#", 1)[0]
                            if href in seen:
                                continue
                            if any(token in href.lower() for token in blocked):
                                continue
                            try:
                                check_url(href, self.scope)
                            except BrowserScopeError:
                                continue
                            if same_origin and urllib.parse.urlsplit(href).netloc != origin:
                                continue
                            queue.append((href, depth + 1))
                except Exception as exc:  # noqa: BLE001 - a failed page is evidence
                    pages.append(
                        {
                            "url": _redact_query(current),
                            "depth": depth,
                            "error": type(exc).__name__,
                        }
                    )
                finally:
                    page.close()
        finally:
            context.close()
        return pages

    def xss_canary(
        self,
        url: str,
        param: str,
        material: sessions.SessionMaterial | None = None,
    ) -> dict:
        """Inject a unique, self-identifying canary into one GET parameter.

        The payload only sets the document title, so a hit proves script execution without
        exfiltrating anything or modifying server state.
        """
        check_url(url, self.scope)
        token = uuid.uuid4().hex
        marker = f"{XSS_TITLE_PREFIX}{token}"
        payload = f'"><img src=x onerror="document.title=\'{marker}\'">'
        injected = _with_param(url, param, payload)
        context = self.context(material)
        dialogs: list[str] = []
        try:
            page = context.new_page()
            page.on("dialog", lambda dialog: (dialogs.append(dialog.message), dialog.dismiss()))
            snapshot = self._render(page, injected)
            dom = page.content()
        finally:
            context.close()
        return {
            "token": token,
            "param": param,
            "injected_url": _redact_query(injected),
            "status": snapshot.status,
            "final_url": _redact_query(snapshot.final_url),
            "reflected": token in dom,
            "executed": snapshot.title == marker,
            "dialog": bool(dialogs),
            "title": snapshot.title,
            "dom_sha256": snapshot.dom_sha256,
            "dom_bytes": snapshot.dom_bytes,
        }

    def xss_dom(
        self,
        url: str,
        param: str,
        material: sessions.SessionMaterial | None = None,
    ) -> dict:
        """Try the same title-only canary through the query and the fragment."""
        check_url(url, self.scope)
        token = uuid.uuid4().hex
        marker = f"{XSS_TITLE_PREFIX}{token}"
        payload = f'"><img src=x onerror="document.title=\'{marker}\'">'
        base = url.split("#", 1)[0]
        variants = {
            "query": _with_param(base, param, payload),
            "fragment": base + "#" + payload.replace(" ", "%20"),
        }
        results: dict[str, dict] = {}
        context = self.context(material)
        try:
            for name, target in variants.items():
                page = context.new_page()
                try:
                    snapshot = self._render(page, target)
                    results[name] = {
                        "url": _redact_query(target),
                        "status": snapshot.status,
                        "title": snapshot.title,
                        "reflected": token in page.content(),
                        "executed": snapshot.title == marker,
                        "dom_sha256": snapshot.dom_sha256,
                        "dom_bytes": snapshot.dom_bytes,
                    }
                except Exception as exc:  # noqa: BLE001 - a blocked variant is evidence
                    results[name] = {"url": _redact_query(target), "error": type(exc).__name__}
                finally:
                    page.close()
        finally:
            context.close()
        return {
            "token": token,
            "param": param,
            "variants": results,
            "executed": any(item.get("executed") for item in results.values()),
            "reflected": any(item.get("reflected") for item in results.values()),
        }


def _redact_query(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    query = "&".join(
        f"{key}=<redacted>" for key in (item.split("=", 1)[0] for item in parts.query.split("&"))
    )
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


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


FORM_SCRIPT = """forms => forms.map(form => ({
  action: form.action || '',
  method: (form.method || 'get').toLowerCase(),
  id: form.id || '',
  inputs: Array.from(form.querySelectorAll('input,textarea,select')).map(field => ({
    name: field.name || '',
    type: (field.type || field.tagName || '').toLowerCase(),
    id: field.id || '',
    autocomplete: field.autocomplete || ''
  })).slice(0, 100)
})).slice(0, 50)"""


def _cap_forms(forms) -> list[dict]:
    capped = []
    for form in forms or []:
        inputs = []
        for item in (form.get("inputs") or [])[:100]:
            inputs.append(
                {
                    "name": redact_text(str(item.get("name", ""))[:200])[0],
                    "type": str(item.get("type", ""))[:20],
                    "id": redact_text(str(item.get("id", ""))[:200])[0],
                    "autocomplete": str(item.get("autocomplete", ""))[:50],
                }
            )
        capped.append(
            {
                "action": _redact_query(str(form.get("action", ""))),
                "method": str(form.get("method", ""))[:10],
                "id": redact_text(str(form.get("id", ""))[:200])[0],
                "inputs": inputs,
            }
        )
    return capped[:50]


def simulate(request) -> dict:
    """Dry-run description for a browser action; touches no target (SPEC §6)."""
    params = request.parameters
    plans = {
        "browser.navigate": "load the URL in Chromium, hash the DOM, and discard the body",
        "browser.authenticated": "replay the operator's session and load the URL",
        "browser.dom_sinks": "inventory dangerous DOM sinks and script sources by name only",
        "browser.form_inventory": "list forms and fields without submitting anything",
        "browser.crawl": "bounded GET-only crawl of in-scope links; hash each DOM",
        "browser.xss_canary": "inject a title-only canary into one GET parameter and check "
        "whether it is reflected or executed",
        "browser.xss_dom": "try the title-only canary through the query and the fragment",
    }
    return {
        "action_id": request.action_id,
        "would": plans.get(request.action_id, "unknown browser action"),
        "targets": list(request.targets),
        "parameter_keys": sorted(params),
        "network": True,
        "cleanup_required": False,
    }


def capture_session(
    url: str,
    output: Path,
    scope_entries: list[str],
    *,
    allow_private: bool = False,
    timeout_seconds: int = 20,
    wait_seconds: int = 120,
    headless: bool = False,
    engine_factory=None,
) -> dict:
    """Open a browser for the operator to log in, then save `storage_state` as 0600.

    Guardski never enters credentials, solves MFA, or reads a profile. The operator drives
    the login; the saved file is the same material the HTTP session commands accept.
    """
    output = Path(output).expanduser()
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise BrowserError(f"refusing to overwrite an existing session file: {output}")
    scope = Scope(tuple(scope_entries), allow_private=allow_private)
    check_url(url, scope)
    factory = engine_factory or (
        lambda: BrowserEngine(scope, headless=headless, timeout_seconds=timeout_seconds)
    )
    with factory() as engine:
        context = engine.context()
        try:
            page = context.new_page()
            page.goto(url, wait_until="domcontentloaded")
            print(
                f"Log in at {_redact_query(page.url)} in the opened browser (MFA included).",
                file=sys.stderr,
            )
            print("Guardski will save the session after you press Enter.", file=sys.stderr)
            _wait_for_operator(wait_seconds)
            state = context.storage_state()
        finally:
            context.close()
    output.write_text(json.dumps(state, indent=2))
    os.chmod(output, 0o600)
    return {
        "path": str(output),
        "cookies": len(state.get("cookies") or []),
        "origins": len(state.get("origins") or []),
        "mode": "0600",
        "note": (
            "Register a reference, never the value: "
            f"guardski credential add <id> --kind web_session --scope <host> "
            f"--ref file:{output} --actor <name>"
        ),
    }


def _wait_for_operator(wait_seconds: int) -> None:
    try:
        if sys.stdin.isatty():
            input("Press Enter after logging in: ")
            return
    except EOFError:
        pass
    time.sleep(max(wait_seconds, 0))
