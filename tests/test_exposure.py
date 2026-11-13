import json

import pytest

from guardski import exposure
from guardski.exposure import (
    Company,
    ExposureError,
    ExposureStore,
    Page,
    SecurityTxt,
    TlsReport,
    analyze,
    assert_public_host,
    load_manifest,
    parse_security_txt,
    render_report,
)


def _page(**overrides):
    page = Page(
        requested_url="https://example.com/",
        final_url="https://example.com/",
        status=200,
        headers={
            "content-type": ["text/html; charset=utf-8"],
            "server": ["nginx/1.18.0"],
        },
        body="<html><body>hello</body></html>",
    )
    for key, value in overrides.items():
        setattr(page, key, value)
    return page


def _tls(**overrides):
    report = TlsReport(
        host="example.com",
        port=443,
        ok=True,
        verified=True,
        protocol="TLSv1.3",
        not_after="Dec  1 00:00:00 2026 GMT",
        days_remaining=300.0,
    )
    for key, value in overrides.items():
        setattr(report, key, value)
    return report


def test_manifest_enriches_former_names(tmp_path):
    yc = tmp_path / "yc.json"
    yc.write_text(
        json.dumps(
            [
                {
                    "slug": "repacket",
                    "name": "Repacket",
                    "website": "https://repacket.com",
                    "former_names": ["0pass Inc.", "0pass"],
                    "batch": "Winter 2023",
                }
            ]
        )
    )
    manifest = tmp_path / "list.txt"
    manifest.write_text("https://www.ycombinator.com/companies/0pass\n")
    companies = load_manifest(manifest, yc)
    assert len(companies) == 1
    assert companies[0].slug == "0pass"
    assert companies[0].name == "Repacket"
    assert companies[0].homepage == "https://repacket.com/"


def test_security_txt_continuation_and_comments():
    fields = parse_security_txt(
        "# comment\nContact: mailto:security@example.com\n"
        "Contact: https://example.com/report\nExpires: 2027-01-01T00:00:00Z\n"
        "Preferred-Languages: en,\n  fr\n"
    )
    assert fields["contact"] == ["mailto:security@example.com", "https://example.com/report"]
    assert fields["preferred-languages"] == ["en, fr"]
    assert "comment" not in fields


def test_analysis_finds_headers_cookies_mixed_content_and_secrets():
    page = _page(
        headers={
            "content-type": ["text/html"],
            "server": ["nginx/1.18.0"],
            "x-powered-by": ["Express"],
            "set-cookie": [
                "sessionid=abc123; Path=/; Secure",
                "prefs=xyz; Path=/; HttpOnly; SameSite=Lax",
            ],
        },
        body=(
            '<html><script src="http://cdn.example.com/app.js"></script>'
            '<a href="/security">Security</a>'
            "<p>AKIAABCDEFGHIJKLMNOP</p></html>"
        ),
    )
    tls = _tls(days_remaining=10.0, not_after="Nov 20 00:00:00 2026 GMT")
    probe = analyze(
        Company(slug="example", name="Example", homepage="https://example.com"),
        page,
        SecurityTxt(url="https://example.com/.well-known/security.txt", status=404),
        tls,
    )
    rules = {finding.rule for finding in probe.findings}
    assert {
        "hsts_missing",
        "csp_missing",
        "xcto_missing",
        "referrer_policy_missing",
        "server_version_disclosure",
        "x_powered_by_disclosure",
        "cookie_missing_httponly",
        "cookie_missing_samesite",
        "mixed_content",
        "potential_secret_exposure",
        "tls_certificate_expiring",
        "security_txt_missing",
    } <= rules
    # The session cookie carried Secure, so that specific finding must be absent.
    assert "cookie_missing_secure" not in rules
    secret = next(f for f in probe.findings if f.rule == "potential_secret_exposure")
    assert "AKIAABCDEFGHIJKLMNOP" not in secret.evidence
    assert "AKIA" in secret.evidence


def test_secret_patterns_require_standalone_tokens():
    # A base64/wasm blob can contain an AKIA-like run by chance.
    encoded = "x" * 40 + "AKIAABCDEFGHIJKLMNOP" + "y" * 40
    page = _page(body=f"<html><script>{encoded}</script></html>")
    probe = analyze(
        Company(slug="example", name="Example"),
        page,
        SecurityTxt(status=404),
        _tls(),
    )
    assert not any(f.rule == "potential_secret_exposure" for f in probe.findings)


def test_security_txt_policy_is_classified_by_disclosure_language():
    company = Company(slug="example", name="Example")
    generic = analyze(
        company,
        _page(),
        SecurityTxt(
            url="https://example.com/.well-known/security.txt",
            status=200,
            fields={
                "contact": ["mailto:security@example.com"],
                "policy": ["https://example.com/faq/security"],
            },
        ),
        _tls(),
    )
    assert generic.authorization == "contact_only"
    vdp = analyze(
        company,
        _page(),
        SecurityTxt(
            url="https://example.com/.well-known/security.txt",
            status=200,
            fields={"policy": ["https://example.com/vulnerability-disclosure"]},
        ),
        _tls(),
    )
    assert vdp.authorization == "vdp_listed"
    platform = analyze(
        company,
        _page(),
        SecurityTxt(
            url="https://example.com/.well-known/security.txt",
            status=200,
            fields={"policy": ["https://hackerone.com/example"]},
        ),
        _tls(),
    )
    assert platform.authorization == "vdp_listed"


def test_csrf_cookie_does_not_require_httponly():
    page = _page(headers={"set-cookie": ["_xsrf=abc; Path=/; SameSite=Lax"]})
    probe = analyze(
        Company(slug="example", name="Example"),
        page,
        SecurityTxt(status=404),
        _tls(),
    )
    rules = {finding.rule for finding in probe.findings}
    assert "cookie_missing_secure" in rules
    assert "cookie_missing_httponly" not in rules
    assert "cookie_missing_samesite" not in rules


def test_short_or_masked_demo_tokens_are_not_reported():
    page = _page(
        body=(
            '<html><div class="secret-field" data-secret-field '
            'data-value="xoxb-1234567890-abcdefghij">demo</div>'
            "<p>xoxb-short-token</p></html>"
        )
    )
    probe = analyze(
        Company(slug="example", name="Example"),
        page,
        SecurityTxt(status=404),
        _tls(),
    )
    assert not any(f.rule == "potential_secret_exposure" for f in probe.findings)


def test_long_standalone_slack_token_is_reported():
    token = "xoxb-" + "1234567890-" * 3 + "abcdefghijklmnopqrstuvwx"
    page = _page(body=f"<html><code>{token}</code></html>")
    probe = analyze(
        Company(slug="example", name="Example"),
        page,
        SecurityTxt(status=404),
        _tls(),
    )
    matches = [f for f in probe.findings if f.rule == "potential_secret_exposure"]
    assert len(matches) == 1
    assert token not in matches[0].evidence


def test_github_target_discovery_filters_navigation_and_mega_orgs():
    page = _page(
        body=(
            '<a href="https://github.com/acme/site">site</a>'
            '<a href="https://github.com/acme/website/tree/main">website</a>'
            '<a href="https://github.com/acme">acme</a>'
            '<a href="https://github.com/acme/site/blob/main/README.md">readme</a>'
            '<a href="https://github.com/login">login</a>'
            '<a href="https://github.com/google/guava">guava</a>'
            '<a href="https://github.com/features/actions">features</a>'
        )
    )
    targets = exposure.github_targets(page)
    assert {(item["owner"], item["repo"]) for item in targets} == {
        ("acme", "site"),
        ("acme", "website"),
        ("acme", ""),
    }


def test_surface_reasons_require_site_or_infra_markers():
    assert "netlify.toml" in exposure._surface_reasons(
        ["public/index.html", "netlify.toml", "src/app.ts"]
    )
    assert exposure._surface_reasons(["src/app.py", "tests/test_app.py"]) == []
    assert "repo-name:website" in exposure._surface_reasons([], "website")


def test_github_verification_and_actionable_summary(tmp_path):
    store = ExposureStore(tmp_path / "exposure.db")
    company = Company(
        slug="example",
        name="Example",
        domain="example.com",
        homepage="https://example.com/",
        status="Active",
    )
    store.upsert_company(company)
    # One repo-fixable finding (HSTS) and one not repo-fixable (TLS).
    store.record(
        analyze(
            company,
            _page(),
            SecurityTxt(status=404),
            _tls(days_remaining=-1.0),
        )
    )
    store.record_github_target("example", "acme", "site", "https://github.com/acme/site", "")
    row = {
        "slug": "example",
        "owner": "acme",
        "repo": "site",
    }

    def fake_api(path):
        if path == "repos/acme/site":
            return {
                "default_branch": "main",
                "private": False,
                "archived": False,
                "fork": False,
                "disabled": False,
                "description": "Website",
                "homepage": "https://example.com",
                "stargazers_count": 10,
            }
        if path.startswith("repos/acme/site/git/trees/"):
            return {"tree": [{"path": "netlify.toml"}, {"path": "public/index.html"}]}
        raise exposure.ExposureError("not found")

    update = exposure.verify_github_target(row, company, api=fake_api)
    assert update["can_pr"] == 1
    assert update["surface"] == 1
    assert update["owned"] == 1
    assert update["ownership"] == "repo-homepage"
    assert "netlify.toml" in update["surface_reason"]
    store.update_github(update)
    summary = exposure.github_summary(store)
    assert summary["companies_can_pr"] == 1
    assert summary["companies_surface_repo"] == 1
    assert summary["companies_actionable"] == 1
    assert summary["actionable"][0]["fixable"] >= 1
    store.close()


def test_plain_http_is_a_material_finding():
    page = _page(final_url="http://example.com/")
    probe = analyze(
        Company(slug="example", name="Example"),
        page,
        SecurityTxt(status=404),
        _tls(host="", error="empty host"),
    )
    rules = {finding.rule for finding in probe.findings}
    assert "https_not_enforced" in rules


def test_nonsecurity_links_do_not_create_a_disclosure_channel():
    page = _page(
        body='<html><a href="https://twitter.com/example">Twitter</a>'
        '<a href="/product/security">Product security</a>'
        '<a href="/security">Trust &amp; safety</a></html>'
    )
    probe = analyze(
        Company(slug="example", name="Example"),
        page,
        SecurityTxt(status=404),
        _tls(),
    )
    assert probe.authorization == "none"
    assert probe.authorization_evidence == ""


def test_dedicated_security_host_is_a_contact_channel():
    page = _page(body='<html><a href="https://security.example.com/">Security</a></html>')
    probe = analyze(
        Company(slug="example", name="Example"),
        page,
        SecurityTxt(status=404),
        _tls(),
    )
    assert probe.authorization == "contact_only"
    assert "security.example.com" in probe.authorization_evidence


def test_responsible_disclosure_link_is_vdp_listed():
    page = _page(body='<html><a href="/responsible-disclosure">Responsible disclosure</a></html>')
    probe = analyze(
        Company(slug="example", name="Example"),
        page,
        SecurityTxt(status=404),
        _tls(),
    )
    assert probe.authorization == "vdp_listed"
    assert probe.vdp_url.endswith("/responsible-disclosure")


def test_bug_bounty_platform_link_is_vdp_listed():
    page = _page(body='<html><a href="https://hackerone.com/example">Bug bounty</a></html>')
    probe = analyze(
        Company(slug="example", name="Example"),
        page,
        SecurityTxt(status=404),
        _tls(),
    )
    assert probe.authorization == "vdp_listed"
    assert probe.vdp_url == "https://hackerone.com/example"


def test_store_roundtrip_resolves_absent_findings(tmp_path):
    store = ExposureStore(tmp_path / "exposure.db")
    company = Company(slug="example", name="Example", homepage="https://example.com/")
    store.upsert_company(company)
    first = analyze(
        company,
        _page(body='<html><script src="http://cdn.example.com/a.js"></script></html>'),
        SecurityTxt(status=404),
        _tls(days_remaining=5.0),
    )
    assert first.findings
    store.record(first)
    assert {row["rule"] for row in store.findings("INFO")} >= {"mixed_content"}
    second = analyze(
        company,
        _page(body="<html>clean</html>"),
        SecurityTxt(status=404),
        _tls(),
    )
    store.record(second)
    active_rules = {row["rule"] for row in store.findings("INFO")}
    assert "mixed_content" not in active_rules
    assert "hsts_missing" in active_rules
    store.close()


def test_report_contains_scope_disclosure_and_redaction(tmp_path):
    store = ExposureStore(tmp_path / "exposure.db")
    company = Company(
        slug="example",
        name="Example",
        domain="example.com",
        homepage="https://example.com/",
        authorization="contact_only",
    )
    store.upsert_company(company)
    probe = analyze(
        company,
        _page(body="<html>AKIAABCDEFGHIJKLMNOP</html>"),
        SecurityTxt(
            url="https://example.com/.well-known/security.txt",
            status=200,
            fields={"contact": ["mailto:security@example.com"]},
        ),
        _tls(days_remaining=-1.0),
    )
    store.record(probe)
    text = render_report(store, "example", min_severity="MEDIUM")
    assert "TLP:CLEAR" in text
    assert "No payloads" in text
    assert "mailto:security@example.com" in text
    assert "AKIAABCDEFGHIJKLMNOP" not in text
    assert "tls_certificate_expired" in text
    store.close()


def test_private_addresses_are_rejected():
    with pytest.raises(ExposureError):
        assert_public_host("127.0.0.1")
    with pytest.raises(ExposureError):
        assert_public_host("localhost")


def test_manifest_rejects_unsupported_scheme(tmp_path):
    source = tmp_path / "companies.json"
    source.write_text(json.dumps([{"slug": "bad", "homepage": "ftp://example.com"}]))
    companies = load_manifest(source)
    assert len(companies) == 1
    assert companies[0].homepage == ""


def test_parked_domains_are_excluded_from_outreach_reports(tmp_path):
    store = ExposureStore(tmp_path / "exposure.db")
    company = Company(
        slug="parked",
        name="Parked",
        homepage="https://parked.example/",
        status="Active",
    )
    store.upsert_company(company)
    probe = analyze(
        company,
        _page(
            final_url="https://parked.example/",
            body="<html>This domain is for sale. Buy this domain today.</html>",
        ),
        SecurityTxt(status=404),
        _tls(days_remaining=-3.0),
    )
    assert probe.disposition == "parked"
    store.record(probe)
    assert store.findings("HIGH")
    written = exposure.write_reports(store, tmp_path / "reports", min_severity="HIGH")
    assert written == []
    written = exposure.write_reports(
        store, tmp_path / "reports", min_severity="HIGH", include_nonlive=True
    )
    assert [item["slug"] for item in written] == ["parked"]
    assert (tmp_path / "reports" / "outreach.csv").is_file()
    assert (tmp_path / "reports" / "SUMMARY.md").is_file()
    store.close()


def test_authorization_record_and_roe_drafts(tmp_path):
    import time

    store = ExposureStore(tmp_path / "exposure.db")
    company = Company(
        slug="example",
        name="Example",
        domain="example.com",
        homepage="https://example.com/",
        authorization="vdp_listed",
        authorization_evidence="https://example.com/security",
    )
    store.upsert_company(company)
    record = store.authorize(
        "example",
        evidence="https://example.com/security/policy",
        reviewed_by="alice",
        scope=["example.com"],
        expires_at=time.time() + 86400,
        notes="Program allows read-only testing; excludes app.example.com",
    )
    assert record["authorization"] == "authorized"
    assert store.summary()["authorized_active"] == 1
    assert [row["slug"] for row in store.authorized()] == ["example"]
    output = tmp_path / "roe"
    result = exposure.roe_draft(store, output)
    assert (output / "authorized" / "example" / "roe.toml").is_file()
    assert (output / "authorized" / "example" / "target.toml").is_file()
    assert any(item["kind"] == "authorized" for item in result["items"])
    text = (output / "authorized" / "example" / "roe.toml").read_text()
    assert 'scope_allow = ["example.com"]' in text
    assert 'id = "external-example"' in text
    store.close()


def test_authorization_rejects_incomplete_or_stale_records(tmp_path):
    import time

    store = ExposureStore(tmp_path / "exposure.db")
    store.upsert_company(Company(slug="example", name="Example", homepage="https://example.com/"))
    with pytest.raises(ExposureError):
        store.authorize(
            "example",
            evidence="not-a-url",
            reviewed_by="alice",
            scope=["example.com"],
            expires_at=time.time() + 100,
        )
    with pytest.raises(ExposureError):
        store.authorize(
            "example",
            evidence="https://example.com/policy",
            reviewed_by="alice",
            scope=[],
            expires_at=time.time() + 100,
        )
    with pytest.raises(ExposureError):
        store.authorize(
            "example",
            evidence="https://example.com/policy",
            reviewed_by="alice",
            scope=["example.com"],
            expires_at=time.time() - 1,
        )
    with pytest.raises(ExposureError):
        store.authorize(
            "missing",
            evidence="https://example.com/policy",
            reviewed_by="alice",
            scope=["example.com"],
            expires_at=time.time() + 100,
        )
    store.close()


def test_outreach_email_is_generated_for_published_channel(tmp_path):
    store = ExposureStore(tmp_path / "exposure.db")
    company = Company(
        slug="example",
        name="Example",
        domain="example.com",
        homepage="https://example.com/",
        authorization="contact_only",
    )
    store.upsert_company(company)
    store.record(
        analyze(
            company,
            _page(),
            SecurityTxt(
                url="https://example.com/.well-known/security.txt",
                status=200,
                fields={"contact": ["mailto:security@example.com"]},
            ),
            _tls(days_remaining=-1.0),
        )
    )
    exposure.write_reports(store, tmp_path / "reports", min_severity="HIGH")
    email = (tmp_path / "reports" / "example" / "email.txt").read_text()
    assert "To: mailto:security@example.com" in email
    assert "Subject: Security disclosure" in email
    store.close()


def test_tls_outage_on_unreachable_host_is_included(tmp_path):
    store = ExposureStore(tmp_path / "exposure.db")
    company = Company(
        slug="outage",
        name="Outage",
        homepage="https://outage.example/",
        status="Active",
    )
    store.upsert_company(company)
    probe = analyze(
        company,
        Page(
            requested_url="https://outage.example/",
            error="URLError: CERTIFICATE_VERIFY_FAILED certificate has expired",
        ),
        SecurityTxt(status=404),
        _tls(days_remaining=-2.0, error="certificate verification failed: expired"),
    )
    assert probe.disposition == "unreachable"
    store.record(probe)
    written = exposure.write_reports(store, tmp_path / "reports", min_severity="HIGH")
    assert [item["slug"] for item in written] == ["outage"]
    store.close()


def test_severity_filter_is_ordered(tmp_path):
    store = ExposureStore(tmp_path / "exposure.db")
    company = Company(slug="example", name="Example", homepage="https://example.com/")
    store.upsert_company(company)
    store.record(
        analyze(
            company,
            _page(),
            SecurityTxt(status=404),
            _tls(days_remaining=-1.0),
        )
    )
    high = {row["severity"] for row in store.findings("HIGH")}
    assert high == {"HIGH"}
    assert exposure.SEVERITY_RANK["HIGH"] < exposure.SEVERITY_RANK["MEDIUM"]
    store.close()
