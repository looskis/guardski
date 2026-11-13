"""Passive external-surface triage and disclosure routing.

This module deliberately stops short of active exploitation. It fetches a small,
fixed set of public documents (homepage, ``security.txt``), inspects the TLS
handshake, and records observations. It never submits payloads, enumerates
paths, brute-forces credentials, or validates a suspected secret.

Active testing of a third party is only lawful with that party's authorization.
The records this module produces carry an explicit ``authorization`` state so a
later, RoE-gated Guardski ``web``/``network`` scan can be scoped to targets that
published a vulnerability disclosure program (VDP).
"""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path

USER_AGENT = (
    "Guardski-Exposure/0.1 (passive public-surface triage; +https://github.com/looskis/guardski)"
)
DEFAULT_DB = Path(".guardski/exposure.db")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}
MAX_BODY = 1_048_576
MAX_REDIRECTS = 4
SECURITY_TXT_PATHS = ("/.well-known/security.txt", "/security.txt")

AUTHORIZATION_STATES = (
    "none",
    "contact_only",
    "vdp_listed",
    "authorized",
)

_BUG_BOUNTY_HOSTS = (
    "hackerone.com",
    "bugcrowd.com",
    "intigriti.com",
    "yeswehack.com",
    "openbugbounty.org",
    "huntr.dev",
    "immunefi.com",
    "synack.com",
)
_VDP_LINK = re.compile(
    r"(responsible[\s_-]?disclosure|vulnerability[\s_-]?disclosure|"
    r"bug[\s_-]?bounty|report a (?:security|vulnerab)|report[\s_-]a[\s_-]vulnerab|"
    r"security[\s_-]?(?:contact|txt|disclosure)|disclosure[\s_-]?policy|"
    r"vulnerability[\s_-]?policy)",
    re.IGNORECASE,
)
_SECURITY_HOST = re.compile(r"^(?:security|vdp)\.", re.IGNORECASE)
_TRUST_HOST = re.compile(r"^trust\.", re.IGNORECASE)
_SESSION_COOKIE = re.compile(r"(sess|sid|auth|token|jwt|login|remember)", re.IGNORECASE)
_CSRF_COOKIE = re.compile(r"(csrf|xsrf)", re.IGNORECASE)
_SERVER_VERSION = re.compile(r"\d+\.\d+")
_SECRET_PATTERNS = (
    ("aws_access_key", "HIGH", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("google_api_key", "INFO", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("github_token", "HIGH", re.compile(r"gh[pousr]_[A-Za-z0-9]{36}")),
    ("stripe_secret_key", "CRITICAL", re.compile(r"sk_live_[0-9a-zA-Z]{24,}")),
    ("slack_token", "HIGH", re.compile(r"xox[baprs]-[A-Za-z0-9-]{30,}")),
    ("private_key", "CRITICAL", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)
_SECRET_ALLOWLIST = re.compile(
    r"(example|placeholder|your[_-]?key|xxxx|0000|test[_-]?key|dummy|redacted|"
    r"data-secret|secret-field|masked)",
    re.IGNORECASE,
)
_PARKED = re.compile(
    r"(domain (?:is )?for sale|buy this domain|this domain (?:has expired|may be for sale)|"
    r"parked (?:free|domain)|sedo\.com|afternic|hugedomains|parkingcrew|bodis\.com|"
    r"domain parking)",
    re.IGNORECASE,
)
_GITHUB_SKIP_OWNERS = frozenset(
    {
        "about",
        "actions",
        "apps",
        "blog",
        "careers",
        "code-security",
        "collections",
        "contact",
        "customer-stories",
        "education",
        "enterprise",
        "events",
        "explore",
        "features",
        "github",
        "join",
        "login",
        "marketplace",
        "nonprofit",
        "open-source",
        "orgs",
        "partners",
        "pricing",
        "readme",
        "resources",
        "security",
        "settings",
        "site",
        "solutions",
        "sponsors",
        "team",
        "topics",
        "training",
        "trending",
        "users",
    }
)
_GITHUB_SKIP_SEGMENTS = frozenset(
    {
        "actions",
        "blob",
        "commits",
        "issues",
        "network",
        "packages",
        "projects",
        "pull",
        "pulls",
        "releases",
        "security",
        "stargazers",
        "tree",
        "watchers",
    }
)
_GITHUB_IGNORE_OWNERS = frozenset(
    {
        "amazon",
        "apple",
        "aws",
        "facebook",
        "google",
        "googleapis",
        "microsoft",
        "netflix",
        "vercel",
    }
)
_SURFACE_MARKERS = (
    "netlify.toml",
    "vercel.json",
    "_headers",
    "staticwebapp.config.json",
    "nginx.conf",
    "caddyfile",
    "next.config.",
    "nuxt.config.",
    "astro.config.",
    "gatsby-config.",
    "middleware.",
    ".well-known/",
    "public/",
    "static/",
    "index.html",
)
_INFRA_MARKERS = (
    "dockerfile",
    "serverless.yml",
    "terraform",
    ".tf",
    "kubernetes",
    "helm/",
    "cloudformation",
    "docusaurus.config.",
)
_WEBSITE_WORDS = re.compile(
    r"website|homepage|home page|landing page|marketing site|company site",
    re.IGNORECASE,
)
_SITE_REPO_NAMES = frozenset(
    {"site", "website", "www", "web", "homepage", "marketing", "frontend", "landing"}
)
_STRONG_SITE_MARKERS = frozenset(
    {
        "netlify.toml",
        "vercel.json",
        "_headers",
        "staticwebapp.config.json",
        "next.config.",
        "nuxt.config.",
        "astro.config.",
        "gatsby-config.",
        "middleware.",
        ".well-known/",
        "nginx.conf",
        "caddyfile",
    }
)
_FIXABLE_IN_REPO = frozenset(
    {
        "security_txt_missing",
        "security_txt_no_contact",
        "security_txt_expired",
        "hsts_missing",
        "csp_missing",
        "xcto_missing",
        "referrer_policy_missing",
        "https_not_enforced",
        "mixed_content",
        "cookie_missing_secure",
        "cookie_missing_httponly",
        "cookie_missing_samesite",
        "server_version_disclosure",
        "x_powered_by_disclosure",
    }
)


class ExposureError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Company:
    slug: str
    name: str = ""
    domain: str = ""
    homepage: str = ""
    batch: str = ""
    industry: str = ""
    status: str = ""
    source: str = ""
    authorization: str = "none"
    authorization_evidence: str = ""


@dataclass(frozen=True)
class FindingDraft:
    rule: str
    severity: str
    title: str
    category: str
    location: str
    evidence: str = ""
    impact: str = ""
    remediation: str = ""
    reference: str = ""


@dataclass
class Page:
    requested_url: str
    final_url: str = ""
    status: int = 0
    headers: dict[str, list[str]] = field(default_factory=dict)
    body: str = ""
    error: str = ""
    truncated: bool = False

    def header(self, name: str) -> str:
        values = self.headers.get(name.lower(), [])
        return ", ".join(v for v in values if v)

    def all(self, name: str) -> list[str]:
        return self.headers.get(name.lower(), [])


@dataclass
class SecurityTxt:
    url: str = ""
    status: int = 0
    fields: dict[str, list[str]] = field(default_factory=dict)
    error: str = ""

    @property
    def contacts(self) -> list[str]:
        return self.fields.get("contact", [])

    @property
    def policies(self) -> list[str]:
        return self.fields.get("policy", [])

    @property
    def expires(self) -> str:
        return (self.fields.get("expires") or [""])[0]


@dataclass
class TlsReport:
    host: str = ""
    port: int = 443
    ok: bool = False
    verified: bool = False
    error: str = ""
    protocol: str = ""
    cipher: str = ""
    subject: str = ""
    issuer: str = ""
    not_before: str = ""
    not_after: str = ""
    days_remaining: float | None = None
    sans: tuple[str, ...] = ()


@dataclass
class Probe:
    company: Company
    page: Page
    security: SecurityTxt
    tls: TlsReport
    links: list[str] = field(default_factory=list)
    findings: list[FindingDraft] = field(default_factory=list)
    authorization: str = "none"
    authorization_evidence: str = ""
    vdp_url: str = ""
    contact: str = ""
    probed_at: float = 0.0
    disposition: str = ""
    error: str = ""


# ---------------------------------------------------------------------------
# Manifest import
# ---------------------------------------------------------------------------


def _slug_from_url(url: str) -> str:
    match = re.search(r"/companies/([a-z0-9-]+)", url)
    return match.group(1) if match else ""


def _domain_from_url(url: str) -> str:
    value = url.strip()
    if not value:
        return ""
    if "//" not in value:
        value = "https://" + value
    host = urllib.parse.urlsplit(value).hostname or ""
    return host.lower().strip(".")


def normalize_homepage(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    if "//" not in value:
        value = "https://" + value
    parts = urllib.parse.urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ExposureError(f"Unsupported homepage URL: {value!r}")
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


def _read_manifest(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix == ".json":
        data = json.loads(text)
        if isinstance(data, dict):
            data = data.get("companies", data.get("targets", []))
        if not isinstance(data, list):
            raise ExposureError("JSON manifest must be a list or contain a 'companies' list")
        return [row for row in data if isinstance(row, dict)]
    if suffix == ".jsonl":
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    if suffix in (".csv", ".tsv"):
        delimiter = "\t" if suffix == ".tsv" else ","
        return list(csv.DictReader(text.splitlines(), delimiter=delimiter))
    rows = []
    for line in text.splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        rows.append({"url": value})
    return rows


_CORPORATE_SUFFIX = re.compile(
    r"-(inc|llc|ltd|corp|corporation|co|company|technologies|technology|labs|ai)$"
)


def _alias(value: object) -> str:
    text = re.sub(r"[^a-z0-9]+", "-", str(value or "").lower()).strip("-")
    return text


def _aliases(item: dict) -> set[str]:
    names = [item.get("slug"), item.get("name"), *(item.get("former_names") or [])]
    aliases = set()
    for name in names:
        value = _alias(name)
        if not value:
            continue
        aliases.add(value)
        stripped = _CORPORATE_SUFFIX.sub("", value)
        if stripped and stripped != value:
            aliases.add(stripped)
    return aliases


def load_manifest(path: Path, yc_data: Path | None = None) -> list[Company]:
    """Build a company list from a URL/JSON/CSV manifest, optionally enriched
    with the public yc-oss company dataset (``all.json``)."""
    yc: dict[str, dict] = {}
    if yc_data:
        raw = json.loads(yc_data.read_text(encoding="utf-8"))
        for item in raw:
            for alias in sorted(_aliases(item)) if isinstance(item, dict) else ():
                yc.setdefault(alias, item)
    companies: dict[str, Company] = {}
    for row in _read_manifest(path):
        url = str(row.get("url") or row.get("yc_url") or row.get("ycombinator") or "").strip()
        slug = str(row.get("slug") or row.get("company_slug") or "").strip() or _slug_from_url(url)
        name = str(row.get("name") or row.get("company") or "").strip()
        homepage = str(row.get("homepage") or row.get("website") or "").strip()
        domain = str(row.get("domain") or "").strip()
        batch = str(row.get("batch") or "").strip()
        industry = str(row.get("industry") or "").strip()
        status = str(row.get("status") or "").strip()
        meta = yc.get(slug, {}) if slug else {}
        if not meta and name:
            meta = yc.get(_alias(name), {})
        if not homepage:
            homepage = str(meta.get("website") or "").strip()
        name = name or str(meta.get("name") or slug)
        batch = batch or str(meta.get("batch") or "")
        industry = industry or str(meta.get("industry") or "")
        status = status or str(meta.get("status") or "")
        if not slug:
            slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or _domain_from_url(homepage)
        if not homepage:
            # A slug alone cannot be probed safely; keep it for reporting gaps.
            homepage = ""
        if homepage:
            try:
                homepage = normalize_homepage(homepage)
            except ExposureError:
                homepage = ""
        if not domain and homepage:
            domain = _domain_from_url(homepage)
        if not slug:
            continue
        companies[slug] = Company(
            slug=slug,
            name=name or slug,
            domain=domain or _domain_from_url(homepage),
            homepage=homepage,
            batch=batch,
            industry=industry,
            status=status,
            source=url or str(meta.get("url") or ""),
        )
    return sorted(companies.values(), key=lambda c: c.slug)


# ---------------------------------------------------------------------------
# Polite HTTP client
# ---------------------------------------------------------------------------


class RateLimiter:
    def __init__(self, rate_per_second: float = 3.0, per_host_seconds: float = 1.0):
        self.interval = 1.0 / max(rate_per_second, 0.1)
        self.per_host = per_host_seconds
        self._lock = threading.Lock()
        self._next_global = 0.0
        self._next_host: dict[str, float] = {}

    def wait(self, host: str) -> None:
        with self._lock:
            now = time.monotonic()
            target = max(self._next_global, self._next_host.get(host, 0.0))
            delay = max(0.0, target - now)
            self._next_global = max(now, target) + self.interval
            self._next_host[host] = max(now, target) + self.per_host
        if delay:
            time.sleep(delay)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _is_public_address(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def assert_public_host(host: str) -> None:
    if not host:
        raise ExposureError("Empty host")
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ExposureError(f"Cannot resolve {host}: {exc}") from exc
    addresses = {info[4][0] for info in infos}
    if not addresses:
        raise ExposureError(f"Cannot resolve {host}")
    for address in addresses:
        if not _is_public_address(address):
            raise ExposureError(f"Refusing non-public address for {host}: {address}")


class HttpClient:
    def __init__(self, timeout: float = 15.0, rate_limit: float = 3.0):
        self.timeout = timeout
        self.limiter = RateLimiter(rate_limit)
        self.opener = urllib.request.build_opener(_NoRedirect())

    def get(self, url: str) -> Page:
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            parts = urllib.parse.urlsplit(current)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                return Page(requested_url=url, error="unsupported URL")
            assert_public_host(parts.hostname)
            self.limiter.wait(parts.hostname)
            request = urllib.request.Request(
                current,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )
            try:
                response = self.opener.open(request, timeout=self.timeout)
                status = response.status
                headers = response.headers
                body = response.read(MAX_BODY + 1)
                location = headers.get("Location", "")
            except urllib.error.HTTPError as exc:
                status = exc.code
                headers = exc.headers
                body = exc.read(MAX_BODY + 1)
                location = headers.get("Location", "") if headers else ""
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
                return Page(requested_url=url, error=f"{type(exc).__name__}: {exc}")
            truncated = len(body) > MAX_BODY
            charset = "utf-8"
            content_type = headers.get("Content-Type", "") if headers else ""
            match = re.search(r"charset=([\w.-]+)", content_type, re.IGNORECASE)
            if match:
                charset = match.group(1)
            try:
                text = body[:MAX_BODY].decode(charset, errors="replace")
            except LookupError:
                text = body[:MAX_BODY].decode("utf-8", errors="replace")
            page = Page(
                requested_url=url,
                final_url=current,
                status=status,
                headers={},
                body=text,
                truncated=truncated,
            )
            if headers:
                for key, value in headers.items():
                    page.headers.setdefault(key.lower(), []).append(value)
            if status in (301, 302, 303, 307, 308) and location:
                current = urllib.parse.urljoin(current, location)
                continue
            return page
        return Page(requested_url=url, final_url=current, error="too many redirects")


# ---------------------------------------------------------------------------
# TLS inspection
# ---------------------------------------------------------------------------


def inspect_tls(host: str, port: int = 443, timeout: float = 10.0) -> TlsReport:
    report = TlsReport(host=host, port=port)
    if not host:
        report.error = "empty host"
        return report
    try:
        assert_public_host(host)
    except ExposureError as exc:
        report.error = str(exc)
        return report
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                report.verified = True
                report.protocol = tls.version() or ""
                cipher = tls.cipher()
                report.cipher = cipher[0] if cipher else ""
                _apply_cert(report, tls.getpeercert())
                report.ok = True
                return report
    except ssl.SSLCertVerificationError as exc:
        report.error = f"certificate verification failed: {exc.verify_message}"
    except (ssl.SSLError, OSError, TimeoutError) as exc:
        report.error = f"{type(exc).__name__}: {exc}"
        return report
    # Retry without verification so the operator still sees the presented
    # certificate metadata; the verification error above remains the finding.
    insecure = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    insecure.check_hostname = False
    insecure.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with insecure.wrap_socket(raw, server_hostname=host) as tls:
                report.protocol = tls.version() or ""
                cipher = tls.cipher()
                report.cipher = cipher[0] if cipher else ""
                _apply_cert(report, tls.getpeercert())
                report.ok = True
    except (ssl.SSLError, OSError, TimeoutError) as exc:
        report.error = f"{report.error}; {type(exc).__name__}: {exc}"
    return report


def _apply_cert(report: TlsReport, cert: dict | None) -> None:
    if not cert:
        return
    report.not_before = cert.get("notBefore", "")
    report.not_after = cert.get("notAfter", "")
    report.subject = _name(cert.get("subject", ()))
    report.issuer = _name(cert.get("issuer", ()))
    sans = []
    for kind, value in cert.get("subjectAltName", ()):
        if kind == "DNS":
            sans.append(value)
    report.sans = tuple(sans)
    if report.not_after:
        try:
            report.days_remaining = round(
                (ssl.cert_time_to_seconds(report.not_after) - time.time()) / 86400, 1
            )
        except ValueError:
            report.days_remaining = None


def _name(parts) -> str:  # noqa: ANN001
    for group in parts:
        for key, value in group:
            if key in ("commonName", "organizationName"):
                return value
    return ""


# ---------------------------------------------------------------------------
# HTML and security.txt parsing
# ---------------------------------------------------------------------------


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self.resources: list[str] = []
        self._anchor: str | None = None
        self._anchor_text: list[str] = []

    def handle_starttag(self, tag, attrs):  # noqa: ANN001
        values = dict(attrs)
        if tag == "a":
            self._anchor = values.get("href", "")
            self._anchor_text = []
        if tag in ("script", "iframe", "form", "object", "embed"):
            target = values.get("src") or values.get("href") or values.get("action")
            if target:
                self.resources.append(target)
        elif tag == "link":
            rel = values.get("rel", "").lower()
            if "stylesheet" in rel or "preload" in rel or "modulepreload" in rel:
                target = values.get("href")
                if target:
                    self.resources.append(target)

    def handle_data(self, data):  # noqa: ANN001
        if self._anchor is not None:
            self._anchor_text.append(data)

    def handle_endtag(self, tag):  # noqa: ANN001
        if tag == "a" and self._anchor is not None:
            self.links.append((self._anchor, " ".join(self._anchor_text).strip()))
            self._anchor = None
            self._anchor_text = []


def parse_security_txt(text: str) -> dict[str, list[str]]:
    """Parse RFC 9116 fields. Continuation lines start with whitespace."""
    fields: dict[str, list[str]] = {}
    last = ""
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if line[:1].isspace() and last:
            fields[last][-1] += " " + line.strip()
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        last = key
        fields.setdefault(key, []).append(value.strip())
    return fields


def _absolute(base: str, value: str) -> str:
    try:
        return urllib.parse.urljoin(base, value)
    except ValueError:
        return value


# ---------------------------------------------------------------------------
# Public GitHub repository discovery (for PR-able remediation)
# ---------------------------------------------------------------------------


def github_targets(page: Page, parser: _LinkParser | None = None) -> list[dict]:
    """Extract plausible company-owned GitHub owners/repos from a public page."""
    if parser is None:
        parser = _LinkParser()
        try:
            parser.feed(page.body)
        except Exception:  # noqa: BLE001 - malformed HTML must not abort discovery
            pass
    results: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for href, _text in parser.links:
        absolute = _absolute(page.final_url, href)
        parts = urllib.parse.urlsplit(absolute)
        if (parts.hostname or "").lower() not in ("github.com", "www.github.com"):
            continue
        segments = [segment for segment in parts.path.split("/") if segment]
        if not segments:
            continue
        owner = segments[0]
        if owner.lower() in _GITHUB_SKIP_OWNERS or owner.lower() in _GITHUB_IGNORE_OWNERS:
            continue
        repo = segments[1] if len(segments) > 1 else ""
        if repo.lower() in _GITHUB_SKIP_SEGMENTS:
            continue
        if repo.endswith(".git"):
            repo = repo[:-4]
        key = (owner.lower(), repo.lower())
        if key in seen:
            continue
        seen.add(key)
        url = f"https://github.com/{owner}" + (f"/{repo}" if repo else "")
        results.append({"owner": owner, "repo": repo, "url": url})
    return results


def _surface_reasons(paths: list[str], repo_name: str = "", description: str = "") -> list[str]:
    """Return website-surface markers only for repos that plausibly serve a site.

    A product/SDK repo that happens to contain a Dockerfile or Kubernetes chart is
    not a place where a production marketing-site header can be fixed.
    """
    lowered = [path.lower() for path in paths]
    name = repo_name.lower()
    description_text = description.lower()
    docs_repo = "docs" in name or "documentation" in description_text
    site_name = name in _SITE_REPO_NAMES and not docs_repo
    site_desc = bool(_WEBSITE_WORDS.search(description)) and not docs_repo
    strong = [
        m for m in _SURFACE_MARKERS if m in _STRONG_SITE_MARKERS and any(m in p for p in lowered)
    ]
    weak = [
        m
        for m in _SURFACE_MARKERS
        if m not in _STRONG_SITE_MARKERS and any(m in p for p in lowered)
    ]
    reasons: list[str] = []
    # Deploy configs are strong evidence even when the repo name is generic.
    if strong and (
        site_name
        or site_desc
        or any(m in ("netlify.toml", "vercel.json", "_headers") for m in strong)
    ):
        reasons = strong + weak
    elif (site_name or site_desc) and weak:
        reasons = weak
    if site_name:
        reasons.append(f"repo-name:{name}")
    elif site_desc:
        reasons.append("repo-description")
    return sorted(set(reasons))[:8]


def _gh_api(path: str) -> object:
    gh = shutil.which("gh")
    if gh:
        try:
            result = subprocess.run(
                [gh, "api", path], capture_output=True, text=True, timeout=45, check=False
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ExposureError(f"gh api failed: {exc}") from exc
        if result.returncode:
            detail = (result.stderr or result.stdout).strip().splitlines()
            raise ExposureError(detail[-1][:300] if detail else "gh api failed")
        return json.loads(result.stdout or "null")
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": USER_AGENT,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(f"https://api.github.com/{path.lstrip('/')}", headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read(8_000_000))
    except urllib.error.HTTPError as exc:
        raise ExposureError(f"GitHub API {exc.code} for {path}") from exc
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        raise ExposureError(f"GitHub API error: {exc}") from exc


def _list_owner_repos(owner: str) -> list[dict]:
    for path in (
        f"users/{owner}/repos?per_page=100&sort=pushed",
        f"orgs/{owner}/repos?per_page=100&sort=pushed",
    ):
        try:
            data = _gh_api(path)
        except ExposureError:
            continue
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
    return []


def _normalize_name(value: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def _host_matches(url: str, domain: str) -> bool:
    if not url or not domain:
        return False
    value = url.strip()
    if "@" in value and "://" not in value and "/" not in value:
        value = value.split("@")[-1]
    if "//" not in value:
        value = "https://" + value
    host = (urllib.parse.urlsplit(value).hostname or "").lower()
    target = domain.lower().strip()
    if target.startswith("www."):
        target = target[4:]
    if host.startswith("www."):
        host = host[4:]
    return bool(host) and (host == target or host.endswith("." + target))


def _owner_info(owner: str, api=_gh_api) -> dict:
    for path in (f"users/{owner}", f"orgs/{owner}"):
        try:
            data = api(path)
        except ExposureError:
            continue
        if isinstance(data, dict):
            return data
    return {}


def _ownership_signal(company: Company, owner: str, data: dict, info: dict) -> str:
    if _host_matches(str(data.get("homepage") or ""), company.domain):
        return "repo-homepage"
    if _host_matches(str(info.get("blog") or ""), company.domain):
        return "owner-website"
    email = str(info.get("email") or "")
    if email and _host_matches(email, company.domain):
        return "owner-email"
    if _normalize_name(owner) in {
        _normalize_name(company.slug),
        _normalize_name(company.name),
        _normalize_name(company.domain.split(".")[0] if company.domain else ""),
    }:
        return "owner-name"
    if _normalize_name(info.get("name")) in {
        _normalize_name(company.name),
        _normalize_name(company.slug),
    }:
        return "org-name"
    return ""


def _repo_score(company: Company, repo: dict) -> int:
    name = str(repo.get("name", "")).lower()
    label = company.domain.split(".")[0].lower() if company.domain else ""
    score = 0
    if name and name in {company.slug.lower(), label}:
        score += 5
    if name in {"site", "website", "www", "web", "homepage", "marketing", "frontend", "docs"}:
        score += 4
    if company.slug and company.slug.lower() in name:
        score += 2
    if repo.get("archived"):
        score -= 10
    if repo.get("fork"):
        score -= 5
    if repo.get("private"):
        score -= 20
    return score


def verify_github_target(row, company: Company, api=_gh_api) -> dict:
    """Resolve one discovered owner/repo into PR-relevant metadata."""
    now = time.time()
    owner = row["owner"]
    repo = row["repo"]
    update = {
        "slug": row["slug"],
        "owner": owner,
        "original_repo": repo,
        "repo": repo,
        "verified_at": now,
        "can_pr": 0,
        "surface": 0,
        "owned": 0,
        "ownership": "",
        "reason": "",
    }
    try:
        if repo:
            data = api(f"repos/{owner}/{repo}")
        else:
            repos = _list_owner_repos(owner)
            if not repos:
                update["reason"] = "owner_only"
                return update
            ranked = sorted(repos, key=lambda item: _repo_score(company, item), reverse=True)
            if not ranked or _repo_score(company, ranked[0]) <= 0:
                update["reason"] = "owner_only"
                return update
            data = ranked[0]
            repo = str(data.get("name", ""))
            update["repo"] = repo
            update["url"] = f"https://github.com/{owner}/{repo}"
        if not isinstance(data, dict):
            update["reason"] = "unexpected_response"
            return update
        branch = str(data.get("default_branch") or "main")
        info = _owner_info(owner, api=api)
        signal = _ownership_signal(company, owner, data, info)
        paths: list[str] = []
        try:
            tree = api(f"repos/{owner}/{repo}/git/trees/{branch}?recursive=1")
            if isinstance(tree, dict):
                paths = [str(item.get("path", "")) for item in tree.get("tree", [])]
        except ExposureError:
            paths = []
        reasons = _surface_reasons(paths, repo, str(data.get("description") or ""))
        update.update(
            {
                "repo": repo,
                "private": int(bool(data.get("private"))),
                "archived": int(bool(data.get("archived"))),
                "fork": int(bool(data.get("fork"))),
                "disabled": int(bool(data.get("disabled"))),
                "default_branch": branch,
                "description": str(data.get("description") or "")[:500],
                "stars": int(data.get("stargazers_count") or 0),
                "surface": int(bool(reasons)),
                "surface_reason": ", ".join(reasons),
                "owned": int(bool(signal)),
                "ownership": signal,
                "can_pr": int(
                    not data.get("private")
                    and not data.get("archived")
                    and not data.get("disabled")
                    and not data.get("fork")
                ),
                "reason": "verified",
            }
        )
    except ExposureError as exc:
        update["reason"] = str(exc)[:300]
    return update


def discover_github(
    store: ExposureStore,
    *,
    limit: int | None = None,
    offset: int = 0,
    slug: str | None = None,
    status: str | None = None,
    refresh: bool = False,
    concurrency: int = 8,
    rate_limit: float = 10.0,
    timeout: float = 10.0,
) -> dict:
    """Fetch homepages that have not been scanned for GitHub links yet."""
    rows = store.github_scan_candidates(refresh=refresh)
    if slug:
        rows = [row for row in rows if row["slug"] == slug]
    if status:
        rows = [row for row in rows if (row["status"] or "").lower() == status.lower()]
    rows = rows[offset:]
    if limit is not None:
        rows = rows[:limit]
    client = HttpClient(timeout=timeout, rate_limit=rate_limit)
    counts = {"requested": len(rows), "scanned": 0, "with_github": 0, "links": 0, "errors": 0}
    if not rows:
        return counts

    def scan(row):
        homepage = row["homepage"] or row["final_url"]
        page = client.get(homepage)
        return row["slug"], page, github_targets(page)

    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = {pool.submit(scan, row): row for row in rows}
        for future in as_completed(futures):
            try:
                slug_value, page, targets = future.result()
            except Exception:  # noqa: BLE001 - one bad homepage must not abort discovery
                row = futures[future]
                store.record_github_scan(row["slug"], page_status=0, error="discovery exception")
                counts["scanned"] += 1
                counts["errors"] += 1
                continue
            store.record_github_scan(
                slug_value,
                page_status=page.status,
                error=page.error,
            )
            counts["scanned"] += 1
            if page.error:
                counts["errors"] += 1
            if targets:
                counts["with_github"] += 1
                counts["links"] += len(targets)
            for target in targets:
                store.record_github_target(
                    slug_value,
                    target["owner"],
                    target["repo"],
                    target["url"],
                    page.final_url or "",
                )
    return counts


def verify_github(
    store: ExposureStore,
    *,
    limit: int | None = None,
    concurrency: int = 4,
    refresh: bool = False,
) -> dict:
    rows = store.github_rows(unverified=not refresh)
    if limit is not None:
        rows = rows[:limit]
    counts = {
        "requested": len(rows),
        "verified": 0,
        "can_pr": 0,
        "surface": 0,
        "owned": 0,
        "errors": 0,
    }
    if not rows:
        return counts

    def work(row):
        company = Company(
            slug=row["slug"],
            name=row["company_name"] or row["slug"],
            domain=row["domain"] or "",
            homepage=row["homepage"] or "",
        )
        return verify_github_target(row, company)

    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = [pool.submit(work, row) for row in rows]
        for future in as_completed(futures):
            update = future.result()
            store.update_github(update)
            counts["verified"] += 1
            if update.get("can_pr"):
                counts["can_pr"] += 1
            if update.get("surface"):
                counts["surface"] += 1
            if update.get("owned"):
                counts["owned"] += 1
            if update.get("reason") not in ("verified", "owner_only"):
                counts["errors"] += 1
    return counts


def github_summary(store: ExposureStore) -> dict:
    companies_scanned = store.db.execute("SELECT COUNT(*) AS n FROM github_scanned").fetchone()["n"]
    with_github = store.db.execute(
        "SELECT COUNT(DISTINCT slug) AS n FROM github_targets"
    ).fetchone()["n"]
    targets = store.db.execute("SELECT COUNT(*) AS n FROM github_targets").fetchone()["n"]
    verified = store.db.execute(
        "SELECT COUNT(*) AS n FROM github_targets WHERE verified_at IS NOT NULL"
    ).fetchone()["n"]
    can_pr = store.db.execute(
        "SELECT COUNT(DISTINCT slug) AS n FROM github_targets WHERE can_pr=1 AND owned=1"
    ).fetchone()["n"]
    owned = store.db.execute("SELECT COUNT(*) AS n FROM github_targets WHERE owned=1").fetchone()[
        "n"
    ]
    surface = store.db.execute(
        """SELECT COUNT(DISTINCT slug) AS n FROM github_targets
        WHERE can_pr=1 AND surface=1 AND owned=1"""
    ).fetchone()["n"]
    actionable = _actionable_github(store)
    return {
        "companies_scanned": companies_scanned,
        "companies_with_github": with_github,
        "targets": targets,
        "targets_verified": verified,
        "targets_owned": owned,
        "companies_can_pr": can_pr,
        "companies_surface_repo": surface,
        "companies_actionable": len(actionable),
        "companies_high_confidence": sum(1 for item in actionable if item["confidence"] == "high"),
        "actionable": actionable,
    }


def _actionable_github(store: ExposureStore) -> list[dict]:
    marks = ",".join("?" for _ in _FIXABLE_IN_REPO)
    rows = store.db.execute(
        f"""SELECT g.slug, c.name, c.domain, g.owner, g.repo, g.url, g.surface_reason,
        (SELECT COUNT(*) FROM findings f WHERE f.slug=g.slug AND f.active=1
         AND f.rule IN ({marks})) AS fixable
        FROM github_targets g JOIN companies c ON c.slug=g.slug
        WHERE g.can_pr=1 AND g.surface=1 AND g.owned=1
        ORDER BY fixable DESC, c.name""",
        sorted(_FIXABLE_IN_REPO),
    ).fetchall()
    actionable = []
    for row in rows:
        if row["fixable"] <= 0:
            continue
        item = dict(row)
        item["url"] = f"https://github.com/{row['owner']}/{row['repo']}"
        item["confidence"] = (
            "high"
            if "repo-name:" in (row["surface_reason"] or "")
            or "repo-description" in (row["surface_reason"] or "")
            else "candidate"
        )
        actionable.append(item)
    return actionable


def write_github_report(store: ExposureStore, output: Path) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    summary = github_summary(store)
    actionable = summary["actionable"]
    rows = store.db.execute(
        """SELECT g.slug, c.name, c.domain, g.owner, g.repo, g.url, g.can_pr, g.surface,
        g.owned, g.ownership, g.reason, g.surface_reason
        FROM github_targets g JOIN companies c ON c.slug=g.slug
        ORDER BY c.name, g.owner, g.repo"""
    ).fetchall()
    csv_path = output / "github_repos.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "slug",
                "company",
                "domain",
                "owner",
                "repo",
                "url",
                "can_pr",
                "surface",
                "owned",
                "ownership",
                "reason",
            ]
        )
        for row in rows:
            writer.writerow(
                [
                    row["slug"],
                    row["name"],
                    row["domain"],
                    row["owner"],
                    row["repo"],
                    row["url"],
                    row["can_pr"],
                    row["surface"],
                    row["owned"],
                    row["ownership"],
                    row["reason"] or row["surface_reason"],
                ]
            )
    lines = [
        "# PR-able remediation candidates",
        "",
        f"Generated: {_fmt_ts(time.time())}",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Companies scanned for GitHub links | {summary['companies_scanned']} |",
        f"| Companies with a GitHub link | {summary['companies_with_github']} |",
        f"| Owner/repo targets | {summary['targets']} |",
        f"| Targets verified | {summary['targets_verified']} |",
        f"| Targets attributed to the company | {summary['targets_owned']} |",
        f"| Companies with an owned, public, non-archived repo | {summary['companies_can_pr']} |",
        f"| Companies with an owned surface repo (site/infra config) | "
        f"{summary['companies_surface_repo']} |",
        f"| Companies with an owned surface repo AND a fixable finding | "
        f"{summary['companies_actionable']} |",
        f"| …of which high-confidence website repos | {summary['companies_high_confidence']} |",
        "",
        "A PR is only actionable when the company links a public, non-archived repository that",
        "plausibly controls the observed surface (for example `netlify.toml`, `vercel.json`,",
        "`next.config.*`, `_headers`, `public/`, or IaC). TLS/DNS findings are not repo-fixable",
        "unless the repo contains certificate or infrastructure configuration.",
        "",
        "## High-confidence website repos",
        "",
    ]
    high = [item for item in actionable if item["confidence"] == "high"]
    candidates = [item for item in actionable if item["confidence"] != "high"]
    if high:
        lines += [
            "| Company | Repo | Fixable findings | Surface signals |",
            "| --- | --- | --- | --- |",
        ]
        for row in high:
            lines.append(
                f"| {row['name']} (`{row['slug']}`) | "
                f"[{row['owner']}/{row['repo']}]({row['url']}) | "
                f"{row['fixable']} | {row['surface_reason']} |"
            )
    else:
        lines.append("None.")
    lines += ["", "## Candidate repos (review whether they control the live surface)", ""]
    if candidates:
        lines += [
            "| Company | Repo | Fixable findings | Surface signals |",
            "| --- | --- | --- | --- |",
        ]
        for row in candidates:
            lines.append(
                f"| {row['name']} (`{row['slug']}`) | "
                f"[{row['owner']}/{row['repo']}]({row['url']}) | "
                f"{row['fixable']} | {row['surface_reason']} |"
            )
    else:
        lines.append("None.")
    lines.append("")
    path = output / "github.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    return {
        "summary": {k: v for k, v in summary.items() if k != "actionable"},
        "path": str(path),
        "csv": str(csv_path),
        "actionable": actionable,
    }


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------


def _redact(match: str) -> str:
    if len(match) <= 8:
        return "*" * len(match)
    return f"{match[:4]}…{match[-2:]} ({len(match)} chars)"


def _cookie_findings(page: Page) -> list[FindingDraft]:
    findings = []
    https = urllib.parse.urlsplit(page.final_url).scheme == "https"
    for raw in page.all("set-cookie"):
        name = raw.split("=", 1)[0].strip()
        lowered = raw.lower()
        if not name:
            continue
        label = "Session" if _SESSION_COOKIE.search(name) else "CSRF"
        if _SESSION_COOKIE.search(name) or _CSRF_COOKIE.search(name):
            if https and "secure" not in lowered:
                findings.append(
                    FindingDraft(
                        "cookie_missing_secure",
                        "MEDIUM",
                        f"{label} cookie {name!r} is set without the Secure attribute",
                        "web",
                        page.final_url,
                        evidence=f"Set-Cookie: {name}=<redacted>; attributes lack Secure",
                        impact="The cookie can be sent over plaintext HTTP and intercepted "
                        "by a network attacker.",
                        remediation="Set the Secure attribute on all session cookies and "
                        "redirect HTTP to HTTPS with HSTS.",
                        reference="https://cheatsheetseries.owasp.org/cheatsheets/"
                        "Session_Management_Cheat_Sheet.html",
                    )
                )
            if _SESSION_COOKIE.search(name) and "httponly" not in lowered:
                findings.append(
                    FindingDraft(
                        "cookie_missing_httponly",
                        "MEDIUM",
                        f"{label} cookie {name!r} is readable by JavaScript",
                        "web",
                        page.final_url,
                        evidence=f"Set-Cookie: {name}=<redacted>; attributes lack HttpOnly",
                        impact="Any cross-site scripting flaw becomes session theft.",
                        remediation="Set HttpOnly on session cookies and keep untrusted "
                        "markup out of the cookie's origin.",
                        reference="https://developer.mozilla.org/en-US/docs/Web/HTTP/"
                        "Cookies#restrict_access_to_cookies",
                    )
                )
            if "samesite" not in lowered:
                findings.append(
                    FindingDraft(
                        "cookie_missing_samesite",
                        "LOW",
                        f"{label} cookie {name!r} has no SameSite attribute",
                        "web",
                        page.final_url,
                        evidence=f"Set-Cookie: {name}=<redacted>; attributes lack SameSite",
                        impact="Cross-site request forgery exposure depends on the "
                        "application's other CSRF defenses.",
                        remediation="Set SameSite=Lax or Strict for session cookies and "
                        "use a per-request CSRF token for state-changing operations.",
                    )
                )
    return findings


def _header_findings(page: Page) -> list[FindingDraft]:
    findings = []
    https = urllib.parse.urlsplit(page.final_url).scheme == "https"
    if not https and page.status and page.status < 400:
        findings.append(
            FindingDraft(
                "https_not_enforced",
                "MEDIUM",
                "The homepage is served over plaintext HTTP",
                "web",
                page.final_url,
                evidence=f"HTTP {page.status} from {page.final_url}",
                impact="Traffic, cookies, and credentials can be read or modified by an "
                "on-path attacker.",
                remediation="Redirect all HTTP requests to HTTPS and enable HSTS on the "
                "HTTPS virtual host.",
            )
        )
    if https and not page.header("strict-transport-security"):
        findings.append(
            FindingDraft(
                "hsts_missing",
                "MEDIUM",
                "HTTP Strict Transport Security is not enabled",
                "web",
                page.final_url,
                evidence="No Strict-Transport-Security response header on the HTTPS response",
                impact="First-visit and downgrade attacks can strip TLS; cookies marked "
                "without Secure can leak.",
                remediation="Serve `Strict-Transport-Security: max-age=31536000; "
                "includeSubDomains` after confirming every subdomain supports HTTPS.",
                reference="https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"
                "Strict-Transport-Security",
            )
        )
    csp = page.header("content-security-policy")
    if not csp:
        findings.append(
            FindingDraft(
                "csp_missing",
                "LOW",
                "Content-Security-Policy is not set",
                "web",
                page.final_url,
                evidence="No Content-Security-Policy response header",
                impact="There is no browser-enforced second line of defense against "
                "injected script.",
                remediation="Deploy a restrictive CSP with nonces or hashes; report "
                "violations before enforcing.",
                reference="https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
            )
        )
    if page.header("x-content-type-options").lower() != "nosniff":
        findings.append(
            FindingDraft(
                "xcto_missing",
                "LOW",
                "MIME sniffing protection is not enabled",
                "web",
                page.final_url,
                evidence="X-Content-Type-Options is missing or not `nosniff`",
                impact="Browsers may execute content whose declared type is not the actual type.",
                remediation="Send `X-Content-Type-Options: nosniff` on all responses.",
            )
        )
    if not page.header("referrer-policy"):
        findings.append(
            FindingDraft(
                "referrer_policy_missing",
                "LOW",
                "Referrer-Policy is not set",
                "web",
                page.final_url,
                evidence="No Referrer-Policy response header",
                impact="URLs containing identifiers may leak to third parties through "
                "the Referer header.",
                remediation="Send `Referrer-Policy: strict-origin-when-cross-origin` or stricter.",
            )
        )
    server = page.header("server")
    if server and _SERVER_VERSION.search(server):
        findings.append(
            FindingDraft(
                "server_version_disclosure",
                "LOW",
                "Server banner discloses a software version",
                "web",
                page.final_url,
                evidence=f"Server: {server}",
                impact="Version-specific exploit selection is easier for an attacker.",
                remediation="Remove the version from the Server banner at the proxy or "
                "application server.",
            )
        )
    powered = page.header("x-powered-by")
    if powered:
        findings.append(
            FindingDraft(
                "x_powered_by_disclosure",
                "LOW",
                "X-Powered-By discloses the application stack",
                "web",
                page.final_url,
                evidence=f"X-Powered-By: {powered}",
                impact="Technology-specific attack paths are easier to prioritize.",
                remediation="Disable the X-Powered-By header in the application or reverse proxy.",
            )
        )
    return findings


def _mixed_content(page: Page, parser: _LinkParser) -> list[FindingDraft]:
    if urllib.parse.urlsplit(page.final_url).scheme != "https":
        return []
    insecure = []
    for resource in parser.resources:
        parsed = urllib.parse.urlsplit(_absolute(page.final_url, resource))
        if parsed.scheme == "http":
            insecure.append(resource)
    if not insecure:
        return []
    return [
        FindingDraft(
            "mixed_content",
            "MEDIUM",
            "HTTPS page loads active content over plaintext HTTP",
            "web",
            page.final_url,
            evidence="Plaintext resources: " + ", ".join(sorted(set(insecure))[:10]),
            impact="An on-path attacker can modify the plaintext resource and execute "
            "script in the HTTPS origin.",
            remediation="Serve every script, stylesheet, frame, and form action over "
            "HTTPS; add `upgrade-insecure-requests` to CSP.",
        )
    ]


def _secret_findings(page: Page, parser: _LinkParser) -> list[FindingDraft]:
    findings = []
    for name, severity, pattern in _SECRET_PATTERNS:
        for match in pattern.finditer(page.body):
            before = page.body[match.start() - 1] if match.start() else ""
            after = page.body[match.end()] if match.end() < len(page.body) else ""
            if re.match(r"[A-Za-z0-9+/_=-]", before) or re.match(r"[A-Za-z0-9+/_=-]", after):
                # Encoded blobs (base64, webpack chunks, wasm) routinely contain
                # lookalike tokens; require standalone-token boundaries.
                continue
            context = page.body[max(0, match.start() - 40) : match.start()]
            if _SECRET_ALLOWLIST.search(context):
                continue
            findings.append(
                FindingDraft(
                    "potential_secret_exposure",
                    severity,
                    f"Potential {name.replace('_', ' ')} in public page source",
                    "secret",
                    page.final_url,
                    evidence=f"{name}={_redact(match.group(0))} at byte {match.start()} "
                    "(unvalidated; value not retained)",
                    impact="A live credential in client-side source would allow anyone "
                    "who reads the page to use the associated service.",
                    remediation="Confirm whether the value is a publishable key. If it is a "
                    "secret, rotate it now, remove it from the bundle, and add a "
                    "build-time secret scanner.",
                    reference="https://owasp.org/www-project-top-ten/2017/A3_2017-"
                    "Sensitive_Data_Exposure",
                )
            )
            break
    return findings


def _tls_findings(tls: TlsReport) -> list[FindingDraft]:
    if not tls.host or tls.error == "empty host":
        return []
    findings = []
    if tls.error.startswith("certificate verification failed"):
        findings.append(
            FindingDraft(
                "tls_invalid_certificate",
                "HIGH",
                "TLS certificate does not validate (expired, mismatched, or untrusted)",
                "tls",
                f"{tls.host}:{tls.port}",
                evidence=tls.error,
                impact="Browsers and API clients cannot authenticate the service; users "
                "are trained to click through the warning.",
                remediation="Renew the certificate if it expired, add the hostname to its "
                "subjectAltName if it is mismatched, and serve the full intermediate chain.",
            )
        )
    elif tls.error:
        findings.append(
            FindingDraft(
                "tls_unavailable",
                "INFO",
                "TLS endpoint could not be inspected",
                "tls",
                f"{tls.host}:{tls.port}",
                evidence=tls.error,
                impact="Coverage is incomplete for this asset.",
                remediation="Confirm the intended TLS endpoint and re-run the probe.",
            )
        )
    if tls.days_remaining is not None:
        if tls.days_remaining < 0:
            findings.append(
                FindingDraft(
                    "tls_certificate_expired",
                    "HIGH",
                    "TLS certificate has expired",
                    "tls",
                    f"{tls.host}:{tls.port}",
                    evidence=f"notAfter={tls.not_after} ({abs(tls.days_remaining)} days ago)",
                    impact="Clients that enforce validation fail closed; users may be "
                    "prompted to bypass the warning.",
                    remediation="Renew the certificate and automate renewal with "
                    "monitoring for expiry.",
                )
            )
        elif tls.days_remaining <= 21:
            findings.append(
                FindingDraft(
                    "tls_certificate_expiring",
                    "MEDIUM",
                    "TLS certificate expires within 21 days",
                    "tls",
                    f"{tls.host}:{tls.port}",
                    evidence=f"notAfter={tls.not_after} ({tls.days_remaining} days remaining)",
                    impact="An unrenewed certificate causes an outage and trains users to "
                    "ignore warnings.",
                    remediation="Renew now and alert on certificates with less than 30 days "
                    "remaining.",
                )
            )
    if tls.protocol and tls.protocol in ("TLSv1", "TLSv1.1"):
        findings.append(
            FindingDraft(
                "tls_legacy_protocol",
                "MEDIUM",
                "TLS endpoint negotiates a deprecated protocol",
                "tls",
                f"{tls.host}:{tls.port}",
                evidence=f"negotiated {tls.protocol}",
                impact="Deprecated TLS versions have known weaknesses and are prohibited "
                "by PCI DSS and modern baseline guidance.",
                remediation="Disable TLS 1.0/1.1 and require TLS 1.2 or newer.",
            )
        )
    return findings


def _security_txt_findings(security: SecurityTxt, https: bool) -> list[FindingDraft]:
    findings = []
    if not https:
        return findings
    if security.error:
        return findings
    if security.status == 200 and security.fields:
        if security.expires:
            try:
                expires = datetime.fromisoformat(security.expires.replace("Z", "+00:00"))
                if expires < datetime.now(UTC):
                    findings.append(
                        FindingDraft(
                            "security_txt_expired",
                            "INFO",
                            "security.txt has expired",
                            "disclosure",
                            security.url,
                            evidence=f"Expires: {security.expires}",
                            impact="Researchers may treat the contact channel as stale.",
                            remediation="Update the Expires field (RFC 9116 recommends less "
                            "than one year) and keep contacts current.",
                        )
                    )
            except ValueError:
                pass
        if not security.contacts:
            findings.append(
                FindingDraft(
                    "security_txt_no_contact",
                    "LOW",
                    "security.txt has no Contact field",
                    "disclosure",
                    security.url,
                    evidence="RFC 9116 requires at least one Contact",
                    impact="Researchers cannot route a report to a monitored channel.",
                    remediation="Add a Contact field pointing to a monitored security mailbox "
                    "or web form.",
                )
            )
    elif security.status in (404, 410):
        findings.append(
            FindingDraft(
                "security_txt_missing",
                "INFO",
                "No RFC 9116 security.txt is published",
                "disclosure",
                f"https://{security.url.split('/')[2] if '://' in security.url else ''}"
                "/.well-known/security.txt",
                evidence=f"HTTP {security.status}",
                impact="Researchers have no machine-readable reporting channel.",
                remediation="Publish /.well-known/security.txt with Contact, Policy, "
                "Expires, and Preferred-Languages.",
                reference="https://www.rfc-editor.org/rfc/rfc9116",
            )
        )
    return findings


def discover_channel(
    page: Page, security: SecurityTxt, parser: _LinkParser
) -> tuple[str, str, str]:
    """Return (authorization, evidence, vdp_url)."""
    if security.contacts or security.policies:
        vdp = security.policies[0] if security.policies else ""
        evidence = f"security.txt {security.url}"
        if vdp:
            state = (
                "vdp_listed"
                if re.search(
                    r"disclos|vulnerab|bug|vdp|bounty|hackerone|bugcrowd|intigriti|"
                    r"yeswehack|huntr|immunefi|bugbop|oneleet",
                    vdp,
                    re.IGNORECASE,
                )
                else "contact_only"
            )
        else:
            state = "contact_only"
        return state, evidence, _absolute(security.url, vdp) if vdp else ""
    for href, text in parser.links:
        haystack = f"{href} {text}"
        absolute = _absolute(page.final_url, href)
        host = urllib.parse.urlsplit(absolute).hostname or ""
        path = urllib.parse.urlsplit(absolute).path or "/"
        if any(host == item or host.endswith("." + item) for item in _BUG_BOUNTY_HOSTS):
            return "vdp_listed", f"linked bounty platform {absolute}", absolute
        if _VDP_LINK.search(haystack):
            state = (
                "vdp_listed"
                if re.search(r"policy|disclosure|bounty", haystack, re.I)
                else ("contact_only")
            )
            return state, f"linked disclosure page {absolute}", absolute
        if _SECURITY_HOST.match(host) or (
            _TRUST_HOST.match(host) and re.search(r"security|disclos|vulnerab", path, re.I)
        ):
            return "contact_only", f"dedicated security host {absolute}", absolute
    return "none", "", ""


def analyze(company: Company, page: Page, security: SecurityTxt, tls: TlsReport) -> Probe:
    probe = Probe(company=company, page=page, security=security, tls=tls, probed_at=time.time())
    parser = _LinkParser()
    if page.body:
        try:
            parser.feed(page.body)
        except Exception:  # noqa: BLE001 - malformed HTML must not abort the probe
            pass
    probe.links = [href for href, _ in parser.links]
    findings: list[FindingDraft] = []
    probe.disposition = _disposition(page)
    if page.status and page.status < 400:
        findings.extend(_header_findings(page))
        findings.extend(_cookie_findings(page))
        findings.extend(_mixed_content(page, parser))
        findings.extend(_secret_findings(page, parser))
    elif page.error:
        probe.error = page.error
    if probe.disposition == "parked":
        findings.append(
            FindingDraft(
                "parked_or_expired_domain",
                "INFO",
                "The hostname serves a parked or expired-domain page",
                "inventory",
                page.final_url or company.homepage,
                evidence="Page content matches a domain-parking or expired-domain pattern",
                impact="Remediation observations may be irrelevant if the company no longer "
                "operates this hostname.",
                remediation="Confirm ownership and current use before acting on this report.",
            )
        )
    findings.extend(_tls_findings(tls))
    https = urllib.parse.urlsplit(page.final_url).scheme == "https"
    findings.extend(_security_txt_findings(security, https))
    state, evidence, vdp = discover_channel(page, security, parser)
    probe.authorization = state
    probe.authorization_evidence = evidence
    probe.vdp_url = vdp
    probe.contact = security.contacts[0] if security.contacts else ""
    probe.findings = findings
    return probe


def _disposition(page: Page) -> str:
    if page.error:
        return "unreachable"
    if page.status >= 500 or (page.status >= 400 and len(page.body) < 500):
        return "unreachable"
    if _PARKED.search(page.body):
        return "parked"
    return "live"


def probe_company(company: Company, client: HttpClient) -> Probe:
    if not company.homepage:
        return Probe(
            company=company,
            page=Page(requested_url=""),
            security=SecurityTxt(),
            tls=TlsReport(),
            error="no homepage in manifest",
            authorization="none",
        )
    try:
        page = client.get(company.homepage)
    except ExposureError as exc:
        return Probe(
            company=company,
            page=Page(requested_url=company.homepage, error=str(exc)),
            security=SecurityTxt(),
            tls=TlsReport(),
            error=str(exc),
        )
    parts = urllib.parse.urlsplit(page.final_url or company.homepage)
    security = SecurityTxt()
    for path in SECURITY_TXT_PATHS:
        url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, "", ""))
        candidate = client.get(url)
        if candidate.status and candidate.status < 400 and candidate.body:
            security = SecurityTxt(
                url=url,
                status=candidate.status,
                fields=parse_security_txt(candidate.body),
            )
            break
        security = SecurityTxt(url=url, status=candidate.status, error=candidate.error)
    tls = inspect_tls(parts.hostname or "", 443 if parts.scheme == "https" else 443)
    return analyze(company, page, security, tls)


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------


SCHEMA = """
CREATE TABLE IF NOT EXISTS companies (
    slug TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL DEFAULT '',
    homepage TEXT NOT NULL DEFAULT '',
    batch TEXT NOT NULL DEFAULT '',
    industry TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    authorization TEXT NOT NULL DEFAULT 'none',
    authorization_evidence TEXT NOT NULL DEFAULT '',
    vdp_url TEXT NOT NULL DEFAULT '',
    contact TEXT NOT NULL DEFAULT '',
    updated_at REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS probes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL,
    probed_at REAL NOT NULL,
    final_url TEXT NOT NULL DEFAULT '',
    http_status INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    tls_json TEXT NOT NULL DEFAULT '{}',
    security_json TEXT NOT NULL DEFAULT '{}',
    authorization TEXT NOT NULL DEFAULT 'none',
    disposition TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS probes_slug ON probes(slug, probed_at);
CREATE TABLE IF NOT EXISTS findings (
    fingerprint TEXT PRIMARY KEY,
    slug TEXT NOT NULL,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    location TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '',
    impact TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    reference TEXT NOT NULL DEFAULT '',
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    active INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS findings_slug ON findings(slug, active);
CREATE TABLE IF NOT EXISTS reports (
    slug TEXT NOT NULL,
    generated_at REAL NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    PRIMARY KEY (slug, generated_at)
);
CREATE TABLE IF NOT EXISTS authorizations (
    slug TEXT PRIMARY KEY,
    evidence TEXT NOT NULL,
    reviewed_by TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    approved_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    notes TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS github_targets (
    slug TEXT NOT NULL,
    owner TEXT NOT NULL,
    repo TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    source_url TEXT NOT NULL DEFAULT '',
    discovered_at REAL NOT NULL,
    verified_at REAL,
    private INTEGER,
    archived INTEGER,
    fork INTEGER,
    disabled INTEGER,
    default_branch TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    stars INTEGER NOT NULL DEFAULT 0,
    surface INTEGER NOT NULL DEFAULT 0,
    surface_reason TEXT NOT NULL DEFAULT '',
    owned INTEGER NOT NULL DEFAULT 0,
    ownership TEXT NOT NULL DEFAULT '',
    can_pr INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (slug, owner, repo)
);
CREATE TABLE IF NOT EXISTS github_scanned (
    slug TEXT PRIMARY KEY,
    scanned_at REAL NOT NULL,
    http_status INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT ''
);
"""


class ExposureStore:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(self.path))
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(probes)")}
        if "disposition" not in columns:
            self.db.execute("ALTER TABLE probes ADD COLUMN disposition TEXT NOT NULL DEFAULT ''")
        github_columns = {row[1] for row in self.db.execute("PRAGMA table_info(github_targets)")}
        if "owned" not in github_columns:
            self.db.execute(
                "ALTER TABLE github_targets ADD COLUMN owned INTEGER NOT NULL DEFAULT 0"
            )
        if "ownership" not in github_columns:
            self.db.execute(
                "ALTER TABLE github_targets ADD COLUMN ownership TEXT NOT NULL DEFAULT ''"
            )
        self.db.commit()

    def close(self) -> None:
        self.db.close()

    def upsert_company(self, company: Company) -> None:
        self.db.execute(
            """INSERT INTO companies
            (slug,name,domain,homepage,batch,industry,status,source,authorization,
             authorization_evidence,updated_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(slug) DO UPDATE SET
              name=excluded.name, domain=excluded.domain, homepage=excluded.homepage,
              batch=excluded.batch, industry=excluded.industry, status=excluded.status,
              source=excluded.source, updated_at=excluded.updated_at""",
            (
                company.slug,
                company.name,
                company.domain,
                company.homepage,
                company.batch,
                company.industry,
                company.status,
                company.source,
                company.authorization,
                company.authorization_evidence,
                time.time(),
            ),
        )

    def companies(self, missing_probe: bool = False) -> list[sqlite3.Row]:
        if missing_probe:
            return self.db.execute(
                """SELECT c.* FROM companies c
                LEFT JOIN (SELECT DISTINCT slug FROM probes) p ON p.slug=c.slug
                WHERE p.slug IS NULL ORDER BY c.slug"""
            ).fetchall()
        return self.db.execute("SELECT * FROM companies ORDER BY slug").fetchall()

    def record(self, probe: Probe) -> int:
        now = probe.probed_at or time.time()
        cursor = self.db.execute(
            """INSERT INTO probes
            (slug,probed_at,final_url,http_status,error,tls_json,security_json,authorization,
             disposition)
            VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                probe.company.slug,
                now,
                probe.page.final_url,
                probe.page.status,
                probe.error or probe.page.error,
                json.dumps(asdict(probe.tls)),
                json.dumps(
                    {
                        "url": probe.security.url,
                        "status": probe.security.status,
                        "fields": probe.security.fields,
                    }
                ),
                probe.authorization,
                probe.disposition,
            ),
        )
        probe_id = int(cursor.lastrowid or 0)
        self.db.execute("UPDATE findings SET active=0 WHERE slug=?", (probe.company.slug,))
        for finding in probe.findings:
            fingerprint = hashlib.sha256(
                "\x1f".join(
                    (probe.company.slug, finding.rule, finding.location, finding.title)
                ).encode()
            ).hexdigest()
            self.db.execute(
                """INSERT INTO findings
                (fingerprint,slug,rule,severity,title,category,location,evidence,impact,
                 remediation,reference,first_seen,last_seen,active)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,1)
                ON CONFLICT(fingerprint) DO UPDATE SET
                  severity=excluded.severity, title=excluded.title,
                  evidence=excluded.evidence, impact=excluded.impact,
                  remediation=excluded.remediation, reference=excluded.reference,
                  last_seen=excluded.last_seen, active=1""",
                (
                    fingerprint,
                    probe.company.slug,
                    finding.rule,
                    finding.severity,
                    finding.title,
                    finding.category,
                    finding.location,
                    finding.evidence,
                    finding.impact,
                    finding.remediation,
                    finding.reference,
                    now,
                    now,
                ),
            )
        self.db.execute(
            """UPDATE companies SET authorization=?, authorization_evidence=?, vdp_url=?,
            contact=?, updated_at=? WHERE slug=?""",
            (
                probe.authorization,
                probe.authorization_evidence,
                probe.vdp_url,
                probe.contact,
                now,
                probe.company.slug,
            ),
        )
        self.db.commit()
        return probe_id

    def findings(
        self, min_severity: str = "INFO", slug: str | None = None, active: bool = True
    ) -> list[sqlite3.Row]:
        threshold = SEVERITY_RANK.get(min_severity.upper(), len(SEVERITIES))
        rows = self.db.execute(
            "SELECT * FROM findings WHERE active=? ORDER BY slug, severity, rule",
            (1 if active else 0,),
        ).fetchall()
        if slug:
            rows = [row for row in rows if row["slug"] == slug]
        return [row for row in rows if SEVERITY_RANK.get(row["severity"], 99) <= threshold]

    def channels(self) -> list[sqlite3.Row]:
        return self.db.execute(
            """SELECT * FROM companies WHERE authorization IN ('vdp_listed','contact_only')
            ORDER BY slug"""
        ).fetchall()

    def authorize(
        self,
        slug: str,
        *,
        evidence: str,
        reviewed_by: str,
        scope: list[str],
        expires_at: float,
        notes: str = "",
    ) -> dict:
        """Record a human-reviewed authorization with an evidence URL and expiry.

        This is a local audit record, not a signature. It unlocks the existing
        RoE-gated active engine only after an operator reviews the program scope.
        """
        if not evidence.startswith(("http://", "https://")):
            raise ExposureError("--evidence must be an http(s) policy/authorization URL")
        if not reviewed_by.strip():
            raise ExposureError("--reviewed-by is required")
        if not scope:
            raise ExposureError("At least one --scope hostname or CIDR is required")
        if expires_at <= time.time():
            raise ExposureError("--expires must be in the future")
        company = self.db.execute("SELECT slug FROM companies WHERE slug=?", (slug,)).fetchone()
        if company is None:
            raise ExposureError(f"Unknown company: {slug}")
        now = time.time()
        self.db.execute(
            """INSERT INTO authorizations
            (slug,evidence,reviewed_by,scope_json,approved_at,expires_at,notes)
            VALUES (?,?,?,?,?,?,?)
            ON CONFLICT(slug) DO UPDATE SET evidence=excluded.evidence,
              reviewed_by=excluded.reviewed_by, scope_json=excluded.scope_json,
              approved_at=excluded.approved_at, expires_at=excluded.expires_at,
              notes=excluded.notes""",
            (slug, evidence, reviewed_by, json.dumps(scope), now, expires_at, notes),
        )
        self.db.execute(
            "UPDATE companies SET authorization='authorized', "
            "authorization_evidence=?, updated_at=? WHERE slug=?",
            (evidence, now, slug),
        )
        self.db.commit()
        return {
            "slug": slug,
            "authorization": "authorized",
            "reviewed_by": reviewed_by,
            "scope": scope,
            "expires_at": expires_at,
        }

    def authorized(self) -> list[sqlite3.Row]:
        now = time.time()
        return self.db.execute(
            """SELECT a.*, c.name, c.homepage, c.domain FROM authorizations a
            JOIN companies c ON c.slug=a.slug
            WHERE a.expires_at > ? ORDER BY a.slug""",
            (now,),
        ).fetchall()

    def record_github_scan(self, slug: str, *, page_status: int, error: str = "") -> None:
        self.db.execute(
            """INSERT INTO github_scanned (slug,scanned_at,http_status,error) VALUES (?,?,?,?)
            ON CONFLICT(slug) DO UPDATE SET scanned_at=excluded.scanned_at,
              http_status=excluded.http_status, error=excluded.error""",
            (slug, time.time(), page_status, error[:500]),
        )
        self.db.commit()

    def record_github_target(
        self, slug: str, owner: str, repo: str, url: str, source_url: str
    ) -> None:
        self.db.execute(
            """INSERT INTO github_targets (slug,owner,repo,url,source_url,discovered_at)
            VALUES (?,?,?,?,?,?)
            ON CONFLICT(slug,owner,repo) DO UPDATE SET url=excluded.url,
              source_url=excluded.source_url""",
            (slug, owner, repo, url, source_url, time.time()),
        )

    def github_scan_candidates(self, refresh: bool = False) -> list[sqlite3.Row]:
        return self.db.execute(
            """SELECT c.*, p.final_url, p.http_status FROM companies c
            JOIN probes p ON p.id=(
                SELECT id FROM probes WHERE slug=c.slug ORDER BY probed_at DESC, id DESC LIMIT 1
            )
            WHERE p.http_status BETWEEN 200 AND 399
              AND p.disposition IN ('live','unreachable')
              AND (? OR c.slug NOT IN (SELECT slug FROM github_scanned))
            ORDER BY c.slug""",
            (1 if refresh else 0,),
        ).fetchall()

    def github_rows(self, unverified: bool = False) -> list[sqlite3.Row]:
        return self.db.execute(
            """SELECT g.*, c.name AS company_name, c.domain, c.homepage
            FROM github_targets g JOIN companies c ON c.slug=g.slug
            WHERE (? OR g.verified_at IS NULL)
            ORDER BY g.slug, g.owner, g.repo""",
            (0 if unverified else 1,),
        ).fetchall()

    def update_github(self, update: dict) -> None:
        original_repo = update.get("original_repo", update.get("repo", ""))
        allowed = {
            "repo",
            "url",
            "verified_at",
            "private",
            "archived",
            "fork",
            "disabled",
            "default_branch",
            "description",
            "stars",
            "surface",
            "surface_reason",
            "owned",
            "ownership",
            "can_pr",
            "reason",
        }
        fields = [key for key in update if key in allowed]
        if not fields:
            return
        assignments = ", ".join(f"{field}=?" for field in fields)
        try:
            self.db.execute(
                f"UPDATE github_targets SET {assignments} WHERE slug=? AND owner=? AND repo=?",
                [
                    *(update[field] for field in fields),
                    update["slug"],
                    update["owner"],
                    original_repo,
                ],
            )
        except sqlite3.IntegrityError:
            # An owner-only row can resolve to a repo that was already discovered
            # directly from a link; keep the direct row and drop the duplicate.
            self.db.execute(
                "DELETE FROM github_targets WHERE slug=? AND owner=? AND repo=?",
                (update["slug"], update["owner"], original_repo),
            )
        self.db.commit()

    def summary(self) -> dict:
        counts = {
            row["authorization"]: row["n"]
            for row in self.db.execute(
                "SELECT authorization, COUNT(*) AS n FROM companies GROUP BY authorization"
            )
        }
        probed = self.db.execute("SELECT COUNT(DISTINCT slug) AS n FROM probes").fetchone()["n"]
        failed = self.db.execute("SELECT COUNT(*) AS n FROM probes WHERE error!=''").fetchone()["n"]
        severities = {
            row["severity"]: row["n"]
            for row in self.db.execute(
                "SELECT severity, COUNT(*) AS n FROM findings WHERE active=1 GROUP BY severity"
            )
        }
        return {
            "companies": self.db.execute("SELECT COUNT(*) AS n FROM companies").fetchone()["n"],
            "probed": probed,
            "probe_errors": failed,
            "authorization": counts,
            "authorized_active": len(self.authorized()),
            "active_findings": severities,
        }


def probe_all(
    store: ExposureStore,
    *,
    limit: int | None = None,
    offset: int = 0,
    slug: str | None = None,
    authorization: str | None = None,
    status: str | None = None,
    retry_errors: bool = False,
    concurrency: int = 6,
    rate_limit: float = 3.0,
    timeout: float = 15.0,
) -> dict:
    rows = store.companies(missing_probe=not retry_errors)
    if slug:
        rows = [row for row in rows if row["slug"] == slug]
    if authorization:
        rows = [row for row in rows if row["authorization"] == authorization]
    if status:
        rows = [row for row in rows if row["status"].lower() == status.lower()]
    rows = rows[offset:]
    if limit is not None:
        rows = rows[:limit]
    companies = [
        Company(
            slug=row["slug"],
            name=row["name"],
            domain=row["domain"],
            homepage=row["homepage"],
            batch=row["batch"],
            industry=row["industry"],
            status=row["status"],
            source=row["source"],
            authorization=row["authorization"],
            authorization_evidence=row["authorization_evidence"],
        )
        for row in rows
    ]
    client = HttpClient(timeout=timeout, rate_limit=rate_limit)
    results = {"requested": len(companies), "probed": 0, "errors": 0, "findings": 0}
    if not companies:
        return results
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = {pool.submit(probe_company, company, client): company for company in companies}
        for future in as_completed(futures):
            company = futures[future]
            try:
                probe = future.result()
            except Exception as exc:  # noqa: BLE001 - one target must not kill the batch
                probe = Probe(
                    company=company,
                    page=Page(requested_url=company.homepage, error=str(exc)),
                    security=SecurityTxt(),
                    tls=TlsReport(),
                    error=f"{type(exc).__name__}: {exc}",
                    probed_at=time.time(),
                )
            store.record(probe)
            results["probed"] += 1
            if probe.error or probe.page.error:
                results["errors"] += 1
            results["findings"] += len(probe.findings)
    return results


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


def _fmt_ts(value: float | None) -> str:
    if not value:
        return "unknown"
    return datetime.fromtimestamp(value, UTC).strftime("%Y-%m-%d %H:%M UTC")


def _company_findings(store: ExposureStore, slug: str, min_severity: str) -> list[sqlite3.Row]:
    return store.findings(min_severity=min_severity, slug=slug)


def render_report(
    store: ExposureStore,
    slug: str,
    min_severity: str = "MEDIUM",
    sender: str = "an independent security researcher",
) -> str:
    company = store.db.execute("SELECT * FROM companies WHERE slug=?", (slug,)).fetchone()
    if company is None:
        raise ExposureError(f"Unknown company: {slug}")
    probe = store.db.execute(
        "SELECT * FROM probes WHERE slug=? ORDER BY probed_at DESC LIMIT 1", (slug,)
    ).fetchone()
    findings = _company_findings(store, slug, min_severity)
    all_findings = _company_findings(store, slug, "INFO")
    suppressed = len(all_findings) - len(findings)
    tls = json.loads(probe["tls_json"]) if probe else {}
    security = json.loads(probe["security_json"]) if probe else {}
    channel = (
        company["contact"]
        or company["vdp_url"]
        or security.get("fields", {}).get("contact", [""])[0]
        or ""
    )
    authorization = company["authorization"] or "none"
    lines: list[str] = []
    lines.append(f"# External security observations — {company['name']}")
    lines.append("")
    lines.append("**TLP:CLEAR** · prepared for responsible disclosure")
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("| --- | --- |")
    lines.append(f"| Target | {company['name']} (`{company['domain'] or 'unknown'}`) |")
    lines.append(f"| Homepage | {company['homepage'] or 'unknown'} |")
    lines.append(f"| Batch / industry | {company['batch'] or '—'} / {company['industry'] or '—'} |")
    lines.append(f"| Observed | {_fmt_ts(probe['probed_at'] if probe else None)} |")
    lines.append(f"| HTTP result | {probe['http_status'] if probe else 'not probed'} |")
    tls_line = (
        f"{tls.get('protocol') or '—'} · expires {tls.get('not_after') or '—'} "
        f"({tls.get('days_remaining') if tls.get('days_remaining') is not None else '—'} days)"
    )
    if tls.get("error") and not tls.get("not_after"):
        tls_line = f"{tls.get('protocol') or '—'} · {tls['error']}"
    lines.append(f"| TLS | {tls_line} |")
    lines.append(f"| Published channel | {channel or 'none found'} |")
    lines.append(f"| Authorization state | `{authorization}` |")
    lines.append("")
    lines.append(
        "**Scope and method.** Only public, unauthenticated `GET` requests were made to the "
        "homepage, `/security.txt`, and `/.well-known/security.txt`; the TLS handshake was "
        "inspected. No payloads, path enumeration, credential use, or exploitation were "
        "attempted. Findings are observations from those responses and may be false "
        "positives. No customer data was accessed."
    )
    lines.append("")
    if probe and (probe["error"] or not probe["http_status"]):
        lines.append(f"> **Coverage note:** probe error — {probe['error'] or 'no response'}")
        lines.append("")
    lines.append("## Summary")
    lines.append("")
    if findings:
        lines.append("| ID | Severity | Finding | Asset |")
        lines.append("| --- | --- | --- | --- |")
        for row in findings:
            lines.append(
                f"| `{row['fingerprint'][:12]}` | **{row['severity']}** | {row['title']} | "
                f"`{row['location']}` |"
            )
    else:
        lines.append(
            f"No findings at or above **{min_severity}**. "
            f"{suppressed} lower-severity observation(s) are retained in the machine "
            "record and can be supplied on request."
        )
    lines.append("")
    for row in findings:
        lines.append(f"### {row['severity']} — {row['title']}")
        lines.append("")
        lines.append(f"- **ID:** `{row['fingerprint'][:12]}`")
        lines.append(f"- **Rule:** `{row['rule']}` · **category:** {row['category']}")
        lines.append(f"- **Asset:** `{row['location']}`")
        lines.append(f"- **First seen:** {_fmt_ts(row['first_seen'])}")
        if row["evidence"]:
            lines.append(f"- **Observation:** {row['evidence']}")
        if row["impact"]:
            lines.append(f"- **Impact:** {row['impact']}")
        if row["remediation"]:
            lines.append(f"- **Remediation:** {row['remediation']}")
        if row["reference"]:
            lines.append(f"- **Reference:** {row['reference']}")
        lines.append("")
        lines.append("Safe reproduction (read-only):")
        lines.append("")
        lines.append("```sh")
        url = row["location"] if "://" in row["location"] else company["homepage"]
        lines.append(f"curl -sSI -A 'security-research' {url}")
        lines.append("```")
        lines.append("")
    lines.append("## Disclosure")
    lines.append("")
    lines.append(f"Reported by {sender}.")
    if channel:
        lines.append(
            f"This report can be sent to the published channel `{channel}`. If that address "
            "is not monitored, please route it to the security owner. We will not publish "
            "details before a fix or a mutually agreed deadline."
        )
    else:
        lines.append(
            "No security contact or VDP was found. This report is prepared for outreach "
            "through the company's public contact channel. If you operate this service, "
            "publishing `/.well-known/security.txt` (RFC 9116) would give researchers a "
            "reliable route."
        )
    lines.append("")
    lines.append(
        "Requested remediation window: 90 days for HIGH/CRITICAL, 180 days for MEDIUM, "
        "unless a different coordinated-disclosure timeline is agreed. We do not request "
        "a reward. Please reply with a tracking ID and expected fix date."
    )
    lines.append("")
    lines.append("---")
    lines.append(
        f"Generated by Guardski exposure triage. Machine record: "
        f"`{store.path}`. Lower-severity observations suppressed from this document: "
        f"{suppressed}."
    )
    lines.append("")
    return "\n".join(lines)


def write_reports(
    store: ExposureStore,
    output: Path,
    *,
    slug: str | None = None,
    min_severity: str = "MEDIUM",
    all_companies: bool = False,
    include_nonlive: bool = False,
    include_inactive: bool = False,
    authorization: str | None = None,
    sender: str = "an independent security researcher",
) -> list[dict]:
    output.mkdir(parents=True, exist_ok=True)
    threshold = min(SEVERITY_RANK.get(min_severity.upper(), 2), len(SEVERITIES) - 1)
    if slug:
        slugs = [slug]
    else:
        levels = SEVERITIES[: threshold + 1]
        rows = store.db.execute(
            """SELECT DISTINCT c.slug FROM companies c
            JOIN findings f ON f.slug=c.slug AND f.active=1
            JOIN probes p ON p.id=(
                SELECT id FROM probes WHERE slug=c.slug ORDER BY probed_at DESC, id DESC LIMIT 1
            )
            WHERE f.severity IN ({})
              AND (? OR p.disposition='live'
                   OR (p.disposition='unreachable' AND substr(f.rule,1,4)='tls_'))
              AND (? OR c.status='' OR c.status='Active')
              AND (? = '' OR c.authorization = ?)
            ORDER BY c.slug""".format(",".join("?" for _ in levels)),
            [
                *levels,
                int(include_nonlive),
                int(include_inactive),
                authorization or "",
                authorization or "",
            ],
        ).fetchall()
        slugs = [row["slug"] for row in rows]
        if all_companies:
            slugs = [row["slug"] for row in store.companies()]
    written = []
    index = []
    for item in slugs:
        text = render_report(store, item, min_severity, sender)
        company = store.db.execute("SELECT * FROM companies WHERE slug=?", (item,)).fetchone()
        directory = output / item
        directory.mkdir(parents=True, exist_ok=True)
        markdown = directory / "report.md"
        markdown.write_text(text, encoding="utf-8")
        payload = {
            "company": dict(company) if company else {},
            "findings": [dict(row) for row in _company_findings(store, item, min_severity)],
            "suppressed_lower_severity": len(_company_findings(store, item, "INFO"))
            - len(_company_findings(store, item, min_severity)),
        }
        (directory / "report.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8"
        )
        if company and (company["contact"] or company["vdp_url"]):
            channel = company["contact"] or company["vdp_url"]
            severity_count = len(payload["findings"])
            email = (
                f"To: {channel}\n"
                f"Subject: Security disclosure — {company['name']} "
                f"({severity_count} observation(s))\n"
                "From: <your name and security contact>\n"
                "X-Disclosure-Policy: coordinated, 90/180 days\n\n" + text
            )
            (directory / "email.txt").write_text(email, encoding="utf-8")
        digest = hashlib.sha256(markdown.read_bytes()).hexdigest()
        store.db.execute(
            "INSERT OR REPLACE INTO reports (slug,generated_at,path,sha256) VALUES (?,?,?,?)",
            (item, time.time(), str(markdown), digest),
        )
        written.append({"slug": item, "path": str(markdown), "sha256": digest})
        index.append((company["name"] if company else item, item, len(payload["findings"])))
    store.db.commit()
    if not slug:
        lines = [
            "# External disclosure report index",
            "",
            "| Company | Slug | Findings ≥ " + min_severity + " |",
            "| --- | --- | --- |",
        ]
        for name, item, count in index:
            lines.append(f"| {name} | [{item}](./{item}/report.md) | {count} |")
        lines.append("")
        (output / "index.md").write_text("\n".join(lines), encoding="utf-8")
        _write_outreach_csv(store, output, [item["slug"] for item in written])
        write_summary(store, output, min_severity)
    return written


def write_summary(store: ExposureStore, output: Path, min_severity: str = "MEDIUM") -> Path:
    summary = store.summary()
    live = store.db.execute(
        """SELECT COUNT(*) AS n FROM companies c
        JOIN probes p ON p.id=(
            SELECT id FROM probes WHERE slug=c.slug ORDER BY probed_at DESC, id DESC LIMIT 1
        ) WHERE p.disposition='live'"""
    ).fetchone()["n"]
    levels = SEVERITIES[: min(SEVERITY_RANK.get(min_severity.upper(), 2), len(SEVERITIES) - 1) + 1]
    rows = store.db.execute(
        """SELECT f.slug, f.severity, f.rule, f.title, f.location, c.name, c.status
        FROM findings f JOIN companies c ON c.slug=f.slug
        WHERE f.active=1 AND f.severity IN ({})
        ORDER BY CASE f.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1
                 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END, f.slug
        LIMIT 100""".format(",".join("?" for _ in levels)),
        levels,
    ).fetchall()
    rule_counts = store.db.execute(
        """SELECT severity, rule, COUNT(*) AS n FROM findings WHERE active=1
        GROUP BY severity, rule ORDER BY n DESC"""
    ).fetchall()
    lines = [
        "# External exposure portfolio summary",
        "",
        f"Generated: {_fmt_ts(time.time())} · threshold: **{min_severity}**",
        "",
        "## Coverage",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Companies imported | {summary['companies']} |",
        f"| Companies probed | {summary['probed']} |",
        f"| Latest probe live | {live} |",
        f"| Probe errors | {summary['probe_errors']} |",
        f"| Active authorizations | {summary['authorized_active']} |",
        "",
        "## Authorization / disclosure routing",
        "",
        "| State | Companies |",
        "| --- | --- |",
    ]
    for state, count in sorted(summary["authorization"].items()):
        lines.append(f"| `{state}` | {count} |")
    lines += ["", "## Findings by rule", "", "| Severity | Rule | Count |", "| --- | --- | --- |"]
    for row in rule_counts:
        lines.append(f"| {row['severity']} | `{row['rule']}` | {row['n']} |")
    lines += [
        "",
        f"## Findings at or above {min_severity}",
        "",
    ]
    if rows:
        lines += ["| Severity | Company | Asset | Finding |", "| --- | --- | --- | --- |"]
        for row in rows:
            lines.append(
                f"| **{row['severity']}** | {row['name']} (`{row['slug']}`) | "
                f"`{row['location']}` | {row['title']} |"
            )
    else:
        lines.append(f"No active findings at or above {min_severity} in this batch.")
    lines += [
        "",
        "## Method and limits",
        "",
        "Only public, unauthenticated GET requests to the homepage and both security.txt "
        "locations were made, plus a TLS handshake inspection. No payloads, path "
        "enumeration, credential use, or exploitation were attempted. Header and cookie "
        "checks are heuristics. A linked VDP is not authorization. Parked, unreachable, "
        "and inactive companies are excluded from outreach reports by default.",
        "",
    ]
    path = output / "SUMMARY.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def _write_outreach_csv(store: ExposureStore, output: Path, slugs: list[str]) -> None:
    path = output / "outreach.csv"
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "slug",
                "company",
                "domain",
                "authorization",
                "channel",
                "critical",
                "high",
                "medium",
                "report",
                "sha256",
            ]
        )
        for slug in slugs:
            company = store.db.execute("SELECT * FROM companies WHERE slug=?", (slug,)).fetchone()
            if company is None:
                continue
            counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
            for row in store.findings("INFO", slug=slug):
                if row["severity"] in counts:
                    counts[row["severity"]] += 1
            report = output / slug / "report.md"
            digest = hashlib.sha256(report.read_bytes()).hexdigest() if report.is_file() else ""
            writer.writerow(
                [
                    slug,
                    company["name"],
                    company["domain"],
                    company["authorization"],
                    company["contact"] or company["vdp_url"],
                    counts["CRITICAL"],
                    counts["HIGH"],
                    counts["MEDIUM"],
                    str(report),
                    digest,
                ]
            )


def roe_draft(store: ExposureStore, output: Path) -> dict:
    """Emit unsigned RoE/config drafts.

    ``authorized/`` is populated only from a human-recorded authorization with an
    evidence URL, scope, and expiry. ``candidates/`` is populated from VDP-listed
    companies and is explicitly *not* authorization. A human must review the
    program scope and sign the RoE before any active scan runs.
    """
    output.mkdir(parents=True, exist_ok=True)
    authorized_dir = output / "authorized"
    candidate_dir = output / "candidates"
    authorized_dir.mkdir(parents=True, exist_ok=True)
    candidate_dir.mkdir(parents=True, exist_ok=True)
    items = []
    now = time.time()
    for row in store.authorized():
        scope = json.loads(row["scope_json"])
        roe = f"""# Unsigned draft for {row["name"]} ({row["slug"]}).
# Evidence: {row["evidence"]}
# Reviewed by: {row["reviewed_by"]}
# Review the program scope and time window, then sign before scanning.
[roe]
id = "external-{row["slug"]}"
issued_at = {int(now)}
expires_at = {int(row["expires_at"])}
scope_allow = {json.dumps(scope)}
scope_exclude = []
max_tier = "A"
max_intensity = 2
max_actions_per_minute = 10
max_tasks_per_hour = 30
discovery = false
allowed_actions = [
  "recon.http_fingerprint",
  "recon.tls_inspect",
  "confirm.http_status",
]
mode = "transparent"
"""
        target = f"""[[targets]]
id = "{row["slug"]}"
kind = "web"
value = "{row["homepage"]}"
owner = "disclosure"
"""
        slug_dir = authorized_dir / row["slug"]
        slug_dir.mkdir(parents=True, exist_ok=True)
        (slug_dir / "roe.toml").write_text(roe, encoding="utf-8")
        (slug_dir / "target.toml").write_text(target, encoding="utf-8")
        items.append(
            {
                "slug": row["slug"],
                "kind": "authorized",
                "roe": str(slug_dir / "roe.toml"),
                "target": str(slug_dir / "target.toml"),
                "evidence": row["evidence"],
            }
        )
    for row in store.db.execute(
        "SELECT * FROM companies WHERE authorization='vdp_listed' ORDER BY slug"
    ).fetchall():
        if not row["homepage"]:
            continue
        config = f"""# Candidate only — NOT authorization. Review the VDP scope first.
# Source: {row["vdp_url"] or row["authorization_evidence"]}
[[targets]]
id = "{row["slug"]}"
kind = "web"
value = "{row["homepage"]}"
owner = "disclosure"
"""
        path = candidate_dir / f"{row['slug']}.target.toml"
        path.write_text(config, encoding="utf-8")
        items.append(
            {
                "slug": row["slug"],
                "kind": "candidate",
                "target": str(path),
                "vdp": row["vdp_url"],
            }
        )
    return {"drafts": len(items), "items": items}
