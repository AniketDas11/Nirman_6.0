import asyncio
from types import SimpleNamespace
from urllib.parse import urlparse

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import app.engine.shield_proxy as shield_proxy
import app.main as main_module
from app.engine.shield_proxy import (
    DEFAULT_SHIELD_CONTROLS,
    build_hardened_headers,
    classify_shield_redirect,
    evaluate_shield_impact,
    harden_html_body,
    harden_set_cookie,
    is_blocked_sensitive_path,
    is_same_shield_scope,
    rewrite_shield_location,
)
from app.security.ssrf_guard import SSRFError


class FakeRequest:
    def __init__(self, subpath: str = "", query: str = "", method: str = "GET"):
        self.method = method
        self.path_params = {"subpath": subpath}
        self.url = SimpleNamespace(query=query)
        self.headers: dict[str, str] = {}

    async def body(self) -> bytes:
        return b""


class FakeResponse:
    def __init__(self, status_code: int, headers: dict[str, str], content: bytes = b""):
        self.status_code = status_code
        self.headers = httpx.Headers(headers)
        self.content = content
        self.encoding = "utf-8"


class FakeAsyncClient:
    visits: list[str] = []
    responses: list[FakeResponse] = []

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def request(self, method, url, **kwargs):
        self.visits.append(url)
        return self.responses.pop(0)


def fake_validate(raw_url: str):
    parsed = urlparse(raw_url)
    try:
        port = parsed.port
    except ValueError:
        port = 443 if parsed.scheme == "https" else 80
    return SimpleNamespace(
        normalized_url=raw_url,
        hostname=parsed.hostname,
        port=port or (443 if parsed.scheme == "https" else 80),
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


def test_shield_scope_normalizes_www_apex_and_trailing_dot():
    assert is_same_shield_scope("www.example.com", "example.com") is True
    assert is_same_shield_scope("example.com", "www.example.com") is True
    assert is_same_shield_scope("EXAMPLE.com.", "example.com") is True
    assert is_same_shield_scope("evil.com", "example.com") is False


def test_shield_redirects_keep_same_scope_inside_and_pass_external_through():
    kind, resolved = classify_shield_redirect(
        "https://www.example.com/dashboard?tab=1", "https://example.com/login", "example.com", 443
    )
    assert kind == "internal"
    assert rewrite_shield_location(resolved, "shield123") == "/shield/shield123/dashboard?tab=1"

    kind, resolved = classify_shield_redirect(
        "/local/path", "https://example.com/login", "example.com", 443
    )
    assert kind == "internal"

    kind, resolved = classify_shield_redirect(
        "https://accounts.example.net/oauth", "https://example.com", "example.com", 443
    )
    assert kind == "external"
    assert resolved == "https://accounts.example.net/oauth"


def test_injected_csp_stays_compatible_with_live_sites():
    csp = build_hardened_headers(DEFAULT_SHIELD_CONTROLS)["Content-Security-Policy"]
    assert (
        "default-src 'self' https: http: data: blob: 'unsafe-inline' 'unsafe-eval';" in csp
    )
    assert "img-src 'self' https: http: data: blob:;" in csp
    assert "font-src 'self' https: http: data: blob:;" in csp
    assert "connect-src 'self' https: http: wss: ws:;" in csp
    assert "frame-ancestors 'self'" in csp
    assert "object-src 'none'" in csp


def test_html_rewriting_keeps_external_assets_and_rewrites_same_origin():
    html = (
        "<html><head></head><body>"
        '<a href="/about">About</a><a href="https://news.example.org/post">News</a>'
        '<img src="/logo.png"><script src="https://cdn.example.com/app.js"></script>'
        '<form action="https://www.example.com/submit"></form>'
        "</body></html>"
    )
    out = harden_html_body(html, "https://example.com", True, shield_prefix="/shield/shield123")
    assert 'href="/shield/shield123/about"' in out
    assert 'href="https://news.example.org/post"' in out
    assert 'src="/shield/shield123/logo.png"' in out
    assert 'src="https://cdn.example.com/app.js"' in out
    assert 'action="/shield/shield123/submit"' in out
    assert '<base href="/shield/shield123/"' in out


def test_same_domain_redirect_is_followed_without_leaving_shield(monkeypatch):
    FakeAsyncClient.visits = []
    FakeAsyncClient.responses = [
        FakeResponse(302, {"Location": "https://www.example.com/home", "Server": "nginx"}),
        FakeResponse(404, {"Content-Type": "text/html", "Server": "nginx"}, b"<h1>Home</h1>"),
    ]
    monkeypatch.setattr(shield_proxy, "validate_target_url", fake_validate)
    monkeypatch.setattr(shield_proxy.httpx, "AsyncClient", FakeAsyncClient)

    resp = asyncio.run(
        shield_proxy.serve_shielded_upstream(
            "shield123",
            "https://example.com",
            "example.com",
            FakeRequest(),
            DEFAULT_SHIELD_CONTROLS,
        )
    )

    assert resp.status_code == 404
    assert FakeAsyncClient.visits == ["https://example.com", "https://www.example.com/home"]
    assert resp.headers["x-cyberguard-shield"] == "active"
    assert "server" not in resp.headers


def test_external_redirect_is_passed_through_not_fetched(monkeypatch):
    FakeAsyncClient.visits = []
    FakeAsyncClient.responses = [
        FakeResponse(302, {"Location": "https://login.example.net/auth", "Server": "nginx"})
    ]
    monkeypatch.setattr(shield_proxy, "validate_target_url", fake_validate)
    monkeypatch.setattr(shield_proxy.httpx, "AsyncClient", FakeAsyncClient)

    resp = asyncio.run(
        shield_proxy.serve_shielded_upstream(
            "shield123",
            "https://example.com",
            "example.com",
            FakeRequest(subpath="login"),
            DEFAULT_SHIELD_CONTROLS,
        )
    )

    assert resp.status_code == 302
    assert resp.headers["location"] == "https://login.example.net/auth"
    assert FakeAsyncClient.visits == ["https://example.com/login"]


def test_shield_proxy_rejects_direct_open_proxy_attempts(monkeypatch):
    monkeypatch.setattr(shield_proxy, "validate_target_url", fake_validate)
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(
            shield_proxy.serve_shielded_upstream(
                "shield123",
                "https://example.com",
                "example.com",
                FakeRequest(subpath="https://evil.example.org/admin"),
                DEFAULT_SHIELD_CONTROLS,
            )
        )
    assert exc_info.value.status_code == 403


def test_shield_proxy_rejects_private_targets_via_ssrf_guard(monkeypatch):
    def reject_private(_url):
        raise SSRFError("Target resolves to a non-public IP.")

    monkeypatch.setattr(shield_proxy, "validate_target_url", reject_private)
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(
            shield_proxy.serve_shielded_upstream(
                "shield123",
                "https://example.com",
                "example.com",
                FakeRequest(),
                DEFAULT_SHIELD_CONTROLS,
            )
        )
    assert exc_info.value.status_code == 400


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
        assert "cg_active_shield=\"\"" in revoked.headers["set-cookie"]
        assert "Max-Age=0" in revoked.headers["set-cookie"]

        after_revoke = client.get(f"/shield/{shield_id}/")
        assert after_revoke.status_code == 404


def test_upstream_security_headers_are_replaced_not_duplicated(monkeypatch):
    FakeAsyncClient.visits = []
    FakeAsyncClient.responses = [
        FakeResponse(
            200,
            {
                "Content-Type": "text/html",
                "Content-Security-Policy": "default-src 'none'",
                "content-security-policy-report-only": "default-src 'none'",
                "Strict-Transport-Security": "max-age=1",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Server": "nginx",
            },
            b"<html><head></head><body>ok</body></html>",
        )
    ]
    monkeypatch.setattr(shield_proxy, "validate_target_url", fake_validate)
    monkeypatch.setattr(shield_proxy.httpx, "AsyncClient", FakeAsyncClient)

    resp = asyncio.run(
        shield_proxy.serve_shielded_upstream(
            "sid",
            "https://example.com/dashboard",
            "example.com",
            FakeRequest(),
            DEFAULT_SHIELD_CONTROLS,
        )
    )

    csps = resp.headers.getlist("content-security-policy")
    assert len(csps) == 1
    assert "default-src 'self' https: http:" in csps[0]
    assert "content-security-policy-report-only" not in resp.headers
    assert len(resp.headers.getlist("strict-transport-security")) == 1
    assert resp.headers["strict-transport-security"].startswith("max-age=31536000")
    assert resp.headers["x-frame-options"] == "SAMEORIGIN"
    assert resp.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert "cg_active_shield=sid; Path=/; SameSite=Lax" in resp.headers.getlist("set-cookie")


def test_spa_router_shim_runs_before_bundle_and_uses_entry_path():
    html = (
        "<html><head><base href=\"/\">"
        "<script src=\"/assets/main.js\"></script></head><body></body></html>"
    )
    out = harden_html_body(
        html,
        "https://safe-handz-5bi1.vercel.app/dashboard",
        True,
        shield_prefix="/shield/sid",
        page_url="https://safe-handz-5bi1.vercel.app/dashboard",
        entry_path="/dashboard",
    )
    head = out.split("</head>")[0]
    assert head.index("<script>") < head.index("<script src=")
    assert '"/shield/sid"' in out
    assert '"/dashboard"' in out
    assert 'replaceState(null, "",' in out
    assert "window.location.search" in out
    assert "window.location.hash" in out


def test_subpath_assets_resolve_from_origin_root_not_entry_path(monkeypatch):
    FakeAsyncClient.visits = []
    FakeAsyncClient.responses = [
        FakeResponse(200, {"Content-Type": "application/javascript"}, b"console.log(1)")
    ]
    monkeypatch.setattr(shield_proxy, "validate_target_url", fake_validate)
    monkeypatch.setattr(shield_proxy.httpx, "AsyncClient", FakeAsyncClient)

    resp = asyncio.run(
        shield_proxy.serve_shielded_upstream(
            "sid",
            "https://example.com/dashboard",
            "example.com",
            FakeRequest(subpath="assets/app.js"),
            DEFAULT_SHIELD_CONTROLS,
        )
    )

    assert resp.status_code == 200
    assert FakeAsyncClient.visits == ["https://example.com/assets/app.js"]


def test_fallback_proxy_uses_active_shield_cookie(monkeypatch):
    active = SimpleNamespace(
        id="sid",
        origin_url="https://safe-handz-5bi1.vercel.app/dashboard",
        domain="safe-handz-5bi1.vercel.app",
        controls=DEFAULT_SHIELD_CONTROLS,
    )
    monkeypatch.setattr(
        main_module, "_get_active_shield", lambda shield_id: active if shield_id == "sid" else None
    )
    monkeypatch.setattr(shield_proxy, "validate_target_url", fake_validate)
    FakeAsyncClient.visits = []
    FakeAsyncClient.responses = [
        FakeResponse(200, {"Content-Type": "application/javascript"}, b"console.log(1)")
    ]
    monkeypatch.setattr(shield_proxy.httpx, "AsyncClient", FakeAsyncClient)

    with TestClient(main_module.app) as client:
        client.cookies.set("cg_active_shield", "sid")
        resp = client.get("/assets/app.js")

    assert resp.status_code == 200
    assert resp.text == "console.log(1)"
    assert FakeAsyncClient.visits == ["https://safe-handz-5bi1.vercel.app/assets/app.js"]


def test_root_only_proxies_html_for_active_cookie(monkeypatch):
    active = SimpleNamespace(
        id="sid",
        origin_url="https://safe-handz-5bi1.vercel.app/dashboard",
        domain="safe-handz-5bi1.vercel.app",
        controls=DEFAULT_SHIELD_CONTROLS,
    )
    monkeypatch.setattr(
        main_module, "_get_active_shield", lambda shield_id: active if shield_id == "sid" else None
    )
    monkeypatch.setattr(shield_proxy, "validate_target_url", fake_validate)
    FakeAsyncClient.visits = []
    FakeAsyncClient.responses = [
        FakeResponse(
            200,
            {"Content-Type": "text/html"},
            b"<html><head></head><body><script src=\"/assets/main.js\"></script></body></html>",
        )
    ]
    monkeypatch.setattr(shield_proxy.httpx, "AsyncClient", FakeAsyncClient)

    with TestClient(main_module.app) as client:
        plain = client.get("/")
        client.cookies.set("cg_active_shield", "sid")
        html = client.get("/", headers={"Accept": "text/html"})

    assert plain.status_code == 200
    assert plain.json()["service"] == "CyberGuard MSME API"
    assert html.status_code == 200
    assert "replaceState" in html.text
    assert '"/dashboard"' in html.text
    assert FakeAsyncClient.visits == ["https://safe-handz-5bi1.vercel.app/dashboard"]


def test_fallback_never_intercepts_reserved_routes_or_revoked_shields(monkeypatch):
    monkeypatch.setattr(main_module, "_get_active_shield", lambda _shield_id: None)

    with TestClient(main_module.app) as client:
        assert client.get("/api/v1/does-not-exist").status_code == 404
        assert client.get("/docs").status_code == 200
        assert client.get("/health").status_code == 200
        client.cookies.set("cg_active_shield", "sid")
        assert client.get("/assets/app.js").status_code == 404
