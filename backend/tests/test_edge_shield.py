from types import SimpleNamespace
from fastapi.testclient import TestClient

import app.main as main_module
from app.engine.shield_proxy import (
    DEFAULT_SHIELD_CONTROLS,
    build_hardened_headers,
    evaluate_shield_impact,
    harden_html_body,
    harden_set_cookie,
    is_blocked_sensitive_path,
)


def test_build_hardened_headers_includes_owasp_set():
    headers = build_hardened_headers(DEFAULT_SHIELD_CONTROLS)
    assert headers["X-CyberGuard-Shield"] == "active"
    assert "max-age=31536000" in headers["Strict-Transport-Security"]
    assert "object-src 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "SAMEORIGIN"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "strict-origin-when-cross-origin"


def test_harden_set_cookie_appends_missing_flags():
    hardened = harden_set_cookie("sessionid=abc123; Path=/")
    lower = hardened.lower()
    assert "httponly" in lower
    assert "secure" in lower
    assert "samesite=lax" in lower


def test_sensitive_path_blocking():
    assert is_blocked_sensitive_path(".env") is True
    assert is_blocked_sensitive_path("/.git/HEAD") is True
    assert is_blocked_sensitive_path(".htaccess") is True
    assert is_blocked_sensitive_path("index.html") is False


def test_harden_html_body_upgrades_insecure_form_and_adds_base():
    html = '<html><head><title>Demo</title></head><body><form action="http://example.com/login"></form></body></html>'
    out = harden_html_body(html, "https://example.com", fix_html=True)
    assert '<base href="https://example.com/"/>' in out or '<base href="https://example.com/">' in out
    assert 'action="https://example.com/login"' in out


def test_evaluate_shield_impact_keeps_dns_registrar_findings_honest():
    findings = [
        SimpleNamespace(code="MISSING_HSTS"),
        SimpleNamespace(code="MISSING_CSP"),
        SimpleNamespace(code="MISSING_DMARC"),
        SimpleNamespace(code="MISSING_CAA"),
    ]
    fixed, remaining = evaluate_shield_impact(findings, DEFAULT_SHIELD_CONTROLS)
    assert set(fixed) == {"MISSING_HSTS", "MISSING_CSP"}
    assert {f.code for f in remaining} == {"MISSING_DMARC", "MISSING_CAA"}


def test_shield_deploy_requires_explicit_authorization():
    with TestClient(main_module.app) as client:
        resp = client.post(
            "/api/v1/shield/deploy",
            json={"url": "https://example.com", "authorized": False, "controls": DEFAULT_SHIELD_CONTROLS},
        )
        assert resp.status_code == 403


def test_shield_deploy_blocks_dotenv_and_revokes_cleanly(monkeypatch):
    fake_target = SimpleNamespace(
        hostname="example.com",
        normalized_url="https://example.com",
        resolved_ip="93.184.216.34",
    )

    async def fake_run_all_scanners(_target):
        return {}, [], 12

    monkeypatch.setattr(main_module, "validate_target_url", lambda _url: fake_target)
    monkeypatch.setattr(main_module, "run_all_scanners", fake_run_all_scanners)

    with TestClient(main_module.app) as client:
        deploy_resp = client.post(
            "/api/v1/shield/deploy",
            json={
                "url": "https://example.com",
                "authorized": True,
                "approved_by": "Aniket Das",
                "controls": DEFAULT_SHIELD_CONTROLS,
            },
        )
        assert deploy_resp.status_code == 200
        data = deploy_resp.json()
        shield_id = data["shield_id"]
        assert data["fixed_website_url"].endswith(f"/shield/{shield_id}/")
        assert data["injected_headers"]["X-CyberGuard-Shield"] == "active"

        blocked = client.get(f"/shield/{shield_id}/.env")
        assert blocked.status_code == 404

        revoked = client.delete(f"/api/v1/shield/{shield_id}")
        assert revoked.status_code == 200

        after_revoke = client.get(f"/shield/{shield_id}/")
        assert after_revoke.status_code == 404
