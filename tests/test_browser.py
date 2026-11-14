from __future__ import annotations

import json
import stat

import pytest

from guardski import browser, sessions
from guardski.actions import CATALOG, ActionRequest
from guardski.actions.executor import _browser_xss, _browser_xss_dom, execute
from guardski.roe import RoE
from guardski.scanners import Finding

NOW = 1_700_000_000.0


def make_roe(**over):
    base = dict(
        id="r1",
        issued_at=NOW - 10,
        expires_at=NOW + 100_000,
        scope_allow=("10.0.0.0/24",),
        max_tier="B",
        allowed_actions=(
            "browser.navigate",
            "browser.authenticated",
            "browser.dom_sinks",
            "browser.form_inventory",
            "browser.crawl",
            "browser.xss_canary",
            "browser.xss_dom",
        ),
    )
    base.update(over)
    return RoE(**base)


class Snapshot:
    def __init__(self, status=200, title="Dashboard"):
        self.status = status
        self.final_url = "http://10.0.0.5/"
        self.title = title
        self.dom_sha256 = "a" * 64
        self.dom_bytes = 1234
        self.console = [{"type": "console", "text": "ready"}]

    def to_dict(self):
        return {
            "status": self.status,
            "final_url": self.final_url,
            "title": self.title,
            "dom_sha256": self.dom_sha256,
            "dom_bytes": self.dom_bytes,
            "console": self.console,
            "network": [],
        }


class FakeBrowser:
    def __init__(self):
        self.seen = None

    def navigate(self, url, material=None, capture_network=False):
        self.seen = (url, material, capture_network)
        return Snapshot()

    def dom_sinks(self, url, material=None):
        self.seen = (url, material)
        data = Snapshot().to_dict()
        data.update(sinks=[{"sink": "innerHTML", "count": 2}], scripts=["http://10.0.0.5/app.js"])
        return data

    def form_inventory(self, url, material=None):
        self.seen = (url, material)
        data = Snapshot().to_dict()
        data.update(
            forms=[
                {
                    "action": "http://10.0.0.5/login?x=<redacted>",
                    "method": "post",
                    "id": "login",
                    "inputs": [{"name": "user", "type": "text", "id": "u", "autocomplete": ""}],
                }
            ]
        )
        return data

    def crawl(self, url, material=None, **options):
        self.seen = (url, material, options)
        pages = []
        for path in ("/", "/about"):
            data = Snapshot().to_dict()
            data.update(url=f"http://10.0.0.5{path}", depth=0)
            pages.append(data)
        return pages

    def xss_canary(self, url, param, material=None):
        self.seen = (url, param, material)
        return {
            "token": "t",
            "param": param,
            "injected_url": "http://10.0.0.5/?q=<redacted>",
            "status": 200,
            "final_url": "http://10.0.0.5/?q=<redacted>",
            "reflected": True,
            "executed": True,
            "dialog": False,
            "title": "GUARDSKI-XSS-t",
            "dom_sha256": "b" * 64,
            "dom_bytes": 99,
        }

    def xss_dom(self, url, param, material=None):
        self.seen = (url, param, material)
        return {
            "token": "t",
            "param": param,
            "variants": {
                "query": {
                    "url": "http://10.0.0.5/?q=<redacted>",
                    "status": 200,
                    "title": "GUARDSKI-XSS-t",
                    "reflected": True,
                    "executed": True,
                    "dom_sha256": "c" * 64,
                    "dom_bytes": 55,
                },
                "fragment": {
                    "url": "http://10.0.0.5/#<redacted>",
                    "status": 200,
                    "title": "Dashboard",
                    "reflected": False,
                    "executed": False,
                },
            },
            "executed": True,
            "reflected": True,
        }


class FakeTransport:
    def __init__(self):
        self.browser = FakeBrowser()


def seed_finding(store, config):
    target = config.targets[0]
    store.start("r1", target, config)
    store.finish(
        "r1", target, config, [Finding("CVE-1", "vulnerability", "HIGH", "b", "svc")], {}, "", None
    )
    return store.list_findings()[0]["id"]


def test_scope_allows_registered_cidr_and_refuses_everything_else():
    scope = browser.Scope(("10.0.0.0/24",), allow_private=True)
    assert browser.check_url("http://10.0.0.5/app", scope) == "10.0.0.5"
    with pytest.raises(browser.BrowserScopeError, match="outside"):
        browser.check_url("http://10.0.1.5/app", scope)
    with pytest.raises(browser.BrowserScopeError, match="unsupported scheme"):
        browser.check_url("file:///etc/passwd", scope)


def test_scope_always_blocks_metadata_even_when_in_cidr():
    scope = browser.Scope(("169.254.169.254/32",), allow_private=True)
    with pytest.raises(browser.BrowserScopeError, match="refusing"):
        browser.check_url("http://169.254.169.254/latest/meta-data", scope)


def test_scope_refuses_private_without_explicit_permission():
    scope = browser.Scope(("10.0.0.0/24",), allow_private=False)
    with pytest.raises(browser.BrowserScopeError, match="private address"):
        browser.check_url("http://10.0.0.5/", scope)


def test_storage_state_maps_cookies_and_replay_headers_drops_cookie():
    material = sessions.parse_material(
        json.dumps(
            {
                "headers": {"Authorization": "Bearer token", "Cookie": "sid=abc"},
                "cookies": [
                    {
                        "name": "sid",
                        "value": "abc",
                        "domain": "app.test",
                        "path": "/",
                        "secure": True,
                        "expires": 123,
                    }
                ],
            }
        )
    )
    state = browser.storage_state_from_material(material)
    assert state["cookies"][0]["name"] == "sid"
    assert state["cookies"][0]["secure"] is True
    assert state["cookies"][0]["expires"] == 123
    assert browser.replay_headers(material) == {"Authorization": "Bearer token"}


def test_browser_navigate_records_a_hashed_snapshot(config, store):
    fid = seed_finding(store, config)
    transport = FakeTransport()
    request = ActionRequest(
        action_id="browser.navigate",
        tier="A",
        targets=("http://10.0.0.5/",),
        asset_ids=("asset:10.0.0.5",),
        parameters={"url": "http://10.0.0.5/"},
        finding_ids=(fid,),
    )
    result = execute(store, config, make_roe(), request, transport=transport, now=NOW)
    assert result["status"] == "succeeded"
    assert transport.browser.seen[0] == "http://10.0.0.5/"
    row = store.db.execute("SELECT kind, value_json FROM asset_facts").fetchone()
    assert row["kind"] == "browser_render"
    value = json.loads(row["value_json"])
    assert value["dom_sha256"] == "a" * 64
    assert "html" not in json.dumps(value).lower()


def test_browser_authenticated_requires_a_session(config, store, tmp_path):
    request = ActionRequest(
        action_id="browser.authenticated",
        tier="A",
        targets=("http://10.0.0.5/",),
        asset_ids=("asset:10.0.0.5",),
        parameters={"url": "http://10.0.0.5/"},
    )
    result = execute(store, config, make_roe(), request, transport=FakeTransport(), now=NOW)
    assert result["status"] == "failed"
    assert result["detail"] == "missing_credential"


def test_xss_canary_reports_execution_without_storing_the_dom():
    transport = FakeTransport()
    request = ActionRequest(
        action_id="browser.xss_canary",
        tier="B",
        targets=("http://10.0.0.5/",),
        parameters={"url": "http://10.0.0.5/", "param": "q"},
    )
    result = _browser_xss(transport, request)
    assert result.status == "succeeded"
    assert result.detail == "xss_executed"
    value = result.facts[0][3]
    assert value["xss"]["executed"] is True
    assert value["dom_sha256"] == "b" * 64


def test_browser_dom_sinks_and_forms_record_inventory(config, store):
    for action in ("browser.dom_sinks", "browser.form_inventory"):
        request = ActionRequest(
            action_id=action,
            tier="A",
            targets=("http://10.0.0.5/",),
            asset_ids=("asset:10.0.0.5",),
            parameters={"url": "http://10.0.0.5/"},
        )
        result = execute(store, config, make_roe(), request, transport=FakeTransport(), now=NOW)
        assert result["status"] == "succeeded", result
    values = [
        json.loads(row["value_json"])
        for row in store.db.execute(
            "SELECT value_json FROM asset_facts WHERE kind='browser_render'"
        )
    ]
    assert any(value.get("sinks") for value in values)
    assert any(value.get("forms") for value in values)


def test_browser_crawl_records_one_fact_per_page(config, store):
    request = ActionRequest(
        action_id="browser.crawl",
        tier="A",
        targets=("http://10.0.0.5/",),
        asset_ids=("asset:10.0.0.5",),
        parameters={"url": "http://10.0.0.5/", "max_pages": 5, "max_depth": 1},
    )
    result = execute(store, config, make_roe(), request, transport=FakeTransport(), now=NOW)
    assert result["status"] == "succeeded"
    assert result["detail"] == "crawled_2"
    count = store.db.execute(
        "SELECT COUNT(*) FROM asset_facts WHERE kind='browser_render'"
    ).fetchone()[0]
    assert count == 2


def test_xss_dom_reports_whether_the_fragment_executes():
    transport = FakeTransport()
    request = ActionRequest(
        action_id="browser.xss_dom",
        tier="B",
        targets=("http://10.0.0.5/",),
        parameters={"url": "http://10.0.0.5/", "param": "q"},
    )
    result = _browser_xss_dom(transport, request)
    assert result.status == "succeeded"
    assert result.detail == "xss_executed"
    value = result.facts[0][3]
    assert value["xss_dom"]["variants"]["query"]["executed"] is True
    assert value["xss_dom"]["variants"]["fragment"]["executed"] is False


def test_sink_inventory_names_sinks_without_returning_code():
    sinks = browser._sink_inventory(
        "<script>document.getElementById('x').innerHTML = data; eval(x);</script>"
    )
    assert {item["sink"] for item in sinks} == {"innerHTML", "eval"}
    assert all(set(item) == {"sink", "count"} for item in sinks)


def test_xss_canary_is_tier_b(config, store):
    from dataclasses import replace

    assert CATALOG["browser.xss_canary"]["tier"] == "B"
    request = ActionRequest(
        action_id="browser.xss_canary",
        tier="B",
        targets=("http://10.0.0.5/",),
        parameters={"url": "http://10.0.0.5/"},
    )
    config_b = replace(config, agent=replace(config.agent, max_tier="B"))
    result = execute(store, config_b, make_roe(), request, transport=FakeTransport(), now=NOW)
    assert result["status"] == "denied"
    assert result["reason"] == "dry_run"


class FakePage:
    def __init__(self):
        self.url = "http://10.0.0.5/login"

    def goto(self, url, wait_until=None):
        self.url = url
        return None


class FakeContext:
    def __init__(self):
        self.closed = False

    def new_page(self):
        return FakePage()

    def storage_state(self):
        return {
            "cookies": [{"name": "sid", "value": "secret", "domain": "10.0.0.5"}],
            "origins": [{"origin": "http://10.0.0.5", "localStorage": []}],
        }

    def close(self):
        self.closed = True


class FakeEngine:
    def __init__(self):
        self.context_obj = FakeContext()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def context(self):
        return self.context_obj


def test_browser_engine_reports_missing_optional_dependency():
    if browser.available():
        pytest.skip("Playwright is installed in this environment")
    with pytest.raises(browser.BrowserUnavailable, match="Playwright"):
        browser.BrowserEngine(browser.Scope(("10.0.0.0/24",), allow_private=True))


def test_capture_session_writes_0600_and_never_prints_values(tmp_path):
    output = tmp_path / "session.json"
    captured = browser.capture_session(
        "http://10.0.0.5/login",
        output,
        ["10.0.0.0/24"],
        allow_private=True,
        wait_seconds=0,
        engine_factory=FakeEngine,
    )
    assert captured["cookies"] == 1
    assert captured["mode"] == "0600"
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert json.loads(output.read_text())["cookies"][0]["name"] == "sid"
    assert "secret" not in json.dumps(captured)


def test_capture_session_refuses_out_of_scope_and_existing_files(tmp_path):
    with pytest.raises(browser.BrowserScopeError):
        browser.capture_session(
            "http://10.0.1.5/",
            tmp_path / "x.json",
            ["10.0.0.0/24"],
            allow_private=True,
            wait_seconds=0,
            engine_factory=FakeEngine,
        )
    existing = tmp_path / "exists.json"
    existing.write_text("{}")
    with pytest.raises(browser.BrowserError, match="refusing to overwrite"):
        browser.capture_session(
            "http://10.0.0.5/",
            existing,
            ["10.0.0.0/24"],
            allow_private=True,
            wait_seconds=0,
            engine_factory=FakeEngine,
        )
