from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from guardski import credentials, sessions


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        cookie = self.headers.get("Cookie", "")
        admin = "role=admin" in cookie
        if self.path == "/public":
            body, status = b"public", 200
        elif self.path == "/admin":
            body, status = (b"admin secret", 200) if admin else (b"forbidden", 403)
        elif self.path == "/profile":
            body, status = (b"high profile", 200) if admin else (b"low profile", 200)
        else:
            body, status = b"not found", 404
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # noqa: ANN002
        return


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def _session_file(tmp_path, name, role):
    path = tmp_path / f"{name}.json"
    path.write_text(
        json.dumps(
            {
                "headers": {"X-Researcher": "guardski-test"},
                "cookies": [
                    {
                        "name": "role",
                        "value": role,
                        "domain": "127.0.0.1",
                        "path": "/",
                        "secure": False,
                    }
                ],
            }
        )
    )
    path.chmod(0o600)
    return path


def test_parse_json_and_netscape_and_headers():
    material = sessions.parse_material(
        json.dumps(
            {
                "headers": {"Authorization": "Bearer x"},
                "cookies": [
                    {"name": "sid", "value": "v", "domain": ".example.com", "path": "/app"}
                ],
            }
        )
    )
    assert material.headers["Authorization"] == "Bearer x"
    assert material.cookies[0].domain == "example.com"

    jar = "# Netscape HTTP Cookie File\n#HttpOnly_.example.com\tTRUE\t/\tTRUE\t0\tsid\tv\n"
    parsed = sessions.parse_material(jar)
    assert parsed.cookies[0].secure is True
    assert parsed.cookies[0].name == "sid"

    raw = sessions.parse_material("Authorization: Bearer y\nX-Test: 1\n")
    assert raw.headers["X-Test"] == "1"


def test_rejects_crlf_and_unsafe_headers():
    with pytest.raises(sessions.SessionError):
        sessions.parse_material("X-Test: a\rb")
    with pytest.raises(sessions.SessionError):
        sessions.parse_material("Host: evil.test")


def test_scope_matching_is_exact_and_subdomain_only():
    assert sessions.host_in_scope("app.example.com", ["example.com"])
    assert sessions.host_in_scope("example.com", ["example.com"])
    assert not sessions.host_in_scope("example.com.evil.test", ["example.com"])
    assert not sessions.host_in_scope("evil-example.com", ["example.com"])
    assert sessions.host_in_scope("127.0.0.1", ["127.0.0.0/8"])
    assert sessions.host_in_scope("10.1.2.3", ["10.0.0.0/8"])


def test_cookie_filtering_by_domain_path_secure_and_expiry():
    material = sessions.parse_material(
        json.dumps(
            {
                "cookies": [
                    {"name": "host", "value": "1", "domain": "example.com", "path": "/"},
                    {"name": "parent", "value": "2", "domain": ".example.com", "path": "/"},
                    {"name": "path", "value": "3", "domain": "example.com", "path": "/admin"},
                    {
                        "name": "secure",
                        "value": "4",
                        "domain": "example.com",
                        "path": "/",
                        "secure": True,
                    },
                    {
                        "name": "expired",
                        "value": "5",
                        "domain": "example.com",
                        "path": "/",
                        "expires": 1,
                    },
                ]
            }
        )
    )
    headers = sessions.headers_for_url(
        material, "http://example.com/public", ["example.com"], allow_private=True
    )
    cookie = headers["Cookie"]
    assert "host=1" in cookie and "parent=2" in cookie
    assert "path=3" not in cookie
    assert "secure=4" not in cookie
    assert "expired=5" not in cookie


def test_out_of_scope_and_private_destinations_are_rejected():
    material = sessions.parse_material("Authorization: Bearer x\n")
    with pytest.raises(sessions.SessionError):
        sessions.headers_for_url(material, "https://evil.test/", ["example.com"])
    with pytest.raises(sessions.SessionError):
        sessions.headers_for_url(material, "http://127.0.0.1/", ["127.0.0.1"])


def test_diff_detects_authorization_differences(server, config, store, tmp_path):
    low = _session_file(tmp_path, "low", "user")
    high = _session_file(tmp_path, "high", "admin")
    credentials.add_credential(store, "low", "web_session", ["127.0.0.1"], "test", f"file:{low}")
    credentials.add_credential(store, "high", "web_session", ["127.0.0.1"], "test", f"file:{high}")
    report = sessions.compare_sessions(
        store,
        config,
        "low",
        "high",
        [f"{server}/public", f"{server}/admin", f"{server}/profile"],
        allow_private=True,
        delay=0,
    )
    by_path = {row["url"].rsplit("/", 1)[-1]: row for row in report["results"]}
    assert by_path["public"]["verdict"] == "same"
    assert by_path["admin"]["verdict"] == "candidate_more_access"
    assert by_path["profile"]["verdict"] == "content_differs"
    assert report["summary"]["candidate_more_access"] == 1
    # Bodies are hashed, not retained.
    assert "admin secret" not in json.dumps(report)


def test_diff_skips_out_of_scope_urls(server, config, store, tmp_path):
    low = _session_file(tmp_path, "low", "user")
    high = _session_file(tmp_path, "high", "admin")
    credentials.add_credential(store, "low", "web_session", ["127.0.0.1"], "test", f"file:{low}")
    credentials.add_credential(store, "high", "web_session", ["127.0.0.1"], "test", f"file:{high}")
    report = sessions.compare_sessions(
        store, config, "low", "high", ["https://example.com/"], allow_private=True, delay=0
    )
    assert report["results"][0]["verdict"] == "skipped"
    assert "outside the credential scope" in report["results"][0]["detail"]
