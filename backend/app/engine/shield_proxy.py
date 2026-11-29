from __future__ import annotations

import asyncio
import json
from typing import Any, Dict, List, Sequence, Tuple
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup
from fastapi import HTTPException, Response, status

from app.security.ssrf_guard import SSRFError, validate_target_url

DEFAULT_SHIELD_CONTROLS: Dict[str, bool] = {
    "hsts": True,
    "csp": True,
    "security_headers": True,
    "secure_cookies": True,
    "hide_banner": True,
    "block_dotenv": True,
    "fix_html": True,
}

# Lawful web-layer controls only; DNS registrar records (SPF/DMARC/CAA) and
# origin TLS certificates remain outside auto-fix for honest Before -> After scoring.
CONTROL_TO_CODES: Dict[str, set[str]] = {
    "hsts": {"MISSING_HSTS", "WEAK_HSTS", "NO_HTTPS_REDIRECT"},
    "csp": {"MISSING_CSP"},
    "security_headers": {
        "MISSING_X_FRAME_OPTIONS",
        "MISSING_X_CONTENT_TYPE_OPTIONS",
        "MISSING_NOSNIFF",
        "MISSING_REFERRER_POLICY",
    },
    "secure_cookies": {"INSECURE_COOKIE"},
    "hide_banner": {"SERVER_BANNER_LEAK", "VERBOSE_SERVER_BANNER", "POWERED_BY_EXPOSED"},
    "block_dotenv": {"EXPOSED_SENSITIVE_FILE", "EXPOSED_DOTENV", "EXPOSED_GIT_HEAD"},
    "fix_html": {"INSECURE_FORM_ACTION", "MIXED_CONTENT_ACTIVE"},
}

BLOCKED_SENSITIVE_PATHS = (
    ".env",
    ".git",
    ".git/head",
    ".htaccess",
    ".htpasswd",
)

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-encoding",
    "content-length",
}

REDIRECT_STATUSES = (301, 302, 303, 307, 308)

REPLACED_SECURITY_HEADERS = {
    "content-security-policy",
    "content-security-policy-report-only",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
}


def normalize_host(hostname: str | None) -> str:
    """Treat apex and www hosts (and trailing dots) as one shielded scope."""
    if not hostname:
        return ""
    cleaned = hostname.strip().lower().rstrip(".")
    if cleaned.startswith("www."):
        cleaned = cleaned[4:]
    return cleaned


def is_same_shield_scope(
    hostname: str | None,
    domain: str | None,
    port: int | None = None,
    expected_port: int | None = None,
) -> bool:
    if not hostname or not domain:
        return False
    if normalize_host(hostname) != normalize_host(domain):
        return False
    if port is not None and expected_port is not None and int(port) != int(expected_port):
        return False
    return True


def build_hardened_headers(controls: Dict[str, bool]) -> Dict[str, str]:
    headers: Dict[str, str] = {"X-CyberGuard-Shield": "active"}

    if controls.get("hsts"):
        headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

    if controls.get("csp"):
        headers["Content-Security-Policy"] = (
            "default-src 'self' https: http: data: blob: 'unsafe-inline' 'unsafe-eval'; "
            "script-src 'self' https: http: data: blob: 'unsafe-inline' 'unsafe-eval'; "
            "style-src 'self' https: http: data: blob: 'unsafe-inline'; "
            "img-src 'self' https: http: data: blob:; "
            "font-src 'self' https: http: data: blob:; "
            "connect-src 'self' https: http: wss: ws:; "
            "object-src 'none'; "
            "frame-ancestors 'self'; "
            "base-uri 'self' https: http:"
        )

    if controls.get("security_headers"):
        headers["X-Frame-Options"] = "SAMEORIGIN"
        headers["X-Content-Type-Options"] = "nosniff"
        headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    return headers


def harden_set_cookie(raw_cookie: str) -> str:
    lower = raw_cookie.lower()
    updated = raw_cookie
    if "httponly" not in lower:
        updated += "; HttpOnly"
    if "secure" not in lower:
        updated += "; Secure"
    if "samesite" not in lower:
        updated += "; SameSite=Lax"
    return updated


def is_blocked_sensitive_path(subpath: str) -> bool:
    clean = subpath.lstrip("/").lower()
    return any(clean == p or clean.startswith(p + "/") for p in BLOCKED_SENSITIVE_PATHS)


def _rewrite_html_attribute(
    value: str,
    origin_url: str,
    page_url: str,
    shield_prefix: str | None,
    upgrade_http: bool,
) -> str:
    trimmed = value.strip()
    if (
        not trimmed
        or trimmed.startswith(("#", "mailto:", "tel:", "javascript:", "data:", "blob:"))
        or "{{" in trimmed
        or "${" in trimmed
    ):
        return value

    resolved = urljoin(page_url or origin_url, trimmed)
    parsed = urlparse(resolved)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return value

    origin_host = urlparse(origin_url).hostname
    if shield_prefix and is_same_shield_scope(parsed.hostname, origin_host):
        prefix = shield_prefix.rstrip("/")
        rel_path = parsed.path.lstrip("/")
        rewritten = f"{prefix}/{rel_path}" if rel_path else f"{prefix}/"
        if parsed.query:
            rewritten += f"?{parsed.query}"
        if parsed.fragment:
            rewritten += f"#{parsed.fragment}"
        return rewritten

    if upgrade_http and trimmed.lower().startswith("http://"):
        return "https://" + trimmed[7:]
    return value


def harden_html_body(
    html: str,
    origin_url: str,
    fix_html: bool,
    shield_prefix: str | None = None,
    page_url: str | None = None,
    entry_path: str | None = None,
) -> str:
    soup = BeautifulSoup(html, "html.parser")
    effective_page_url = page_url or origin_url

    if shield_prefix:
        for tag in soup.find_all(True):
            for attr in ("href", "src", "action"):
                raw = tag.get(attr)
                if isinstance(raw, str):
                    tag[attr] = _rewrite_html_attribute(
                        raw,
                        origin_url,
                        effective_page_url,
                        shield_prefix,
                        attr in ("src", "action"),
                    )
    elif fix_html:
        for form in soup.find_all("form", action=True):
            if isinstance(form["action"], str) and form["action"].lower().startswith("http://"):
                form["action"] = "https://" + form["action"][7:]
        for tag in soup.find_all(["script", "iframe"], src=True):
            if isinstance(tag["src"], str) and tag["src"].lower().startswith("http://"):
                tag["src"] = "https://" + tag["src"][7:]

    head = soup.find("head")
    if head:
        base_href = (
            shield_prefix.rstrip("/") + "/"
            if shield_prefix
            else origin_url.rstrip("/") + "/"
        )
        existing_base = head.find("base")
        if existing_base is not None and isinstance(existing_base.get("href"), str):
            existing_base["href"] = (
                _rewrite_html_attribute(
                    existing_base["href"],
                    origin_url,
                    effective_page_url,
                    shield_prefix,
                    False,
                )
                if shield_prefix
                else base_href
            )
        elif existing_base is None:
            head.insert(0, soup.new_tag("base", href=base_href))

        if shield_prefix:
            prefix = shield_prefix.rstrip("/")
            real_entry = entry_path or (urlparse(origin_url).path or "/")
            shim_js = (
                "(function(){"
                "var prefix=" + json.dumps(prefix) + ";"
                "var entry=" + json.dumps(real_entry) + ";"
                "var path=window.location.pathname||'/';"
                "if(path.indexOf(prefix)===0){"
                "var real=path.substring(prefix.length)||entry;"
                "if(real.charAt(0)!=='/'){real='/'+real;}"
                "window.history.replaceState(null, \"\", real+(window.location.search||'')+(window.location.hash||''));"
                "}"
                "})();"
            )
            shim = soup.new_tag("script")
            shim.string = shim_js
            head.insert(0, shim)

    return str(soup)


def classify_shield_redirect(
    location: str,
    base_url: str,
    shield_domain: str,
    shield_port: int | None = None,
) -> Tuple[str, str]:
    """Return (kind, resolved_url): internal, external (pass-through), or blocked."""
    resolved = urljoin(base_url, location)
    parsed = urlparse(resolved)
    try:
        port = parsed.port
    except ValueError:
        return "blocked", resolved
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return "blocked", resolved
    if is_same_shield_scope(parsed.hostname, shield_domain, port, shield_port):
        return "internal", resolved
    return "external", resolved


def rewrite_shield_location(resolved_url: str, shield_id: str) -> str:
    parsed = urlparse(resolved_url)
    prefix = f"/shield/{shield_id}".rstrip("/")
    rel_path = parsed.path.lstrip("/")
    location = f"{prefix}/{rel_path}" if rel_path else f"{prefix}/"
    if parsed.query:
        location += f"?{parsed.query}"
    if parsed.fragment:
        location += f"#{parsed.fragment}"
    return location


def _without_location(headers: Any) -> Dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() != "location"}


def _shield_response(
    status_code: int,
    body: bytes,
    content_type: str,
    source_headers: Any,
    controls: Dict[str, bool],
    shield_id: str,
    html_context: Tuple[str, str] | None = None,
    encoding: str | None = None,
    entry_path: str | None = None,
) -> Response:
    out_headers: Dict[str, str] = {}
    for key, value in source_headers.items():
        lower = key.lower()
        if lower in HOP_BY_HOP_HEADERS or lower == "set-cookie":
            continue
        if lower in REPLACED_SECURITY_HEADERS:
            continue
        if controls.get("hide_banner") and lower in ("server", "x-powered-by"):
            continue
        out_headers[key] = value

    out_headers.update(build_hardened_headers(controls))

    out_body = body
    out_media_type = content_type
    if html_context and "text/html" in content_type.lower():
        text_body = body.decode(encoding or "utf-8", errors="replace")
        hardened_html = harden_html_body(
            text_body,
            html_context[0],
            bool(controls.get("fix_html")),
            shield_prefix=f"/shield/{shield_id}",
            page_url=html_context[1],
            entry_path=entry_path,
        )
        out_body = hardened_html.encode("utf-8")
        out_media_type = "text/html; charset=utf-8"

    resp = Response(
        content=out_body,
        status_code=status_code,
        media_type=out_media_type,
        headers=out_headers,
    )
    get_list = getattr(source_headers, "get_list", None)
    cookies = (
        get_list("set-cookie")
        if callable(get_list)
        else [v for k, v in source_headers.items() if k.lower() == "set-cookie"]
    )
    for raw_cookie in cookies:
        resp.headers.append(
            "set-cookie",
            harden_set_cookie(raw_cookie) if controls.get("secure_cookies") else raw_cookie,
        )
    if html_context and "text/html" in content_type.lower():
        resp.headers.append(
            "set-cookie",
            f"cg_active_shield={shield_id}; Path=/; SameSite=Lax",
        )
    return resp


async def serve_shielded_upstream(
    shield_id: str,
    origin_url: str,
    shield_domain: str,
    request: Any,
    controls: Dict[str, bool],
    subpath_override: str | None = None,
) -> Response:
    """Fetch the target through strict SSRF/scope checks and return a hardened response.

    Same-scope redirects are followed internally (so apex <-> www never loops or 403s);
    external redirects are passed through as real 3xx responses instead of JSON errors.
    """
    origin_parsed = urlparse(origin_url)
    expected_port = origin_parsed.port or (443 if origin_parsed.scheme == "https" else 80)
    entry_path = origin_parsed.path or "/"
    subpath = (
        subpath_override
        if subpath_override is not None
        else request.path_params.get("subpath", "")
    )
    origin_root = f"{origin_parsed.scheme}://{origin_parsed.netloc}/"
    current_url = urljoin(origin_root, subpath.lstrip("/")) if subpath else origin_url
    query = getattr(request.url, "query", "")
    if query:
        current_url = f"{current_url}?{query}"

    method = request.method.upper()
    body = await request.body() if method not in ("GET", "HEAD") else None
    forward_headers = {"User-Agent": "CyberGuard-EdgeShield/1.0"}
    content_type = request.headers.get("content-type")
    if content_type:
        forward_headers["Content-Type"] = content_type

    upstream_resp: Any = None
    validated: Any = None
    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False, verify=False) as client:
            for _ in range(4):
                validated = await asyncio.to_thread(validate_target_url, current_url)
                if not is_same_shield_scope(
                    validated.hostname, shield_domain, validated.port, expected_port
                ):
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Cross-domain navigation blocked by CyberGuard Edge Shield scope.",
                    )

                upstream_resp = await client.request(
                    method,
                    validated.normalized_url,
                    headers=forward_headers,
                    content=body,
                )
                location = upstream_resp.headers.get("location")
                if upstream_resp.status_code not in REDIRECT_STATUSES or not location:
                    break

                kind, resolved = classify_shield_redirect(
                    location, validated.normalized_url, shield_domain, expected_port
                )
                if kind == "blocked":
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Unsafe upstream redirect blocked by CyberGuard Edge Shield.",
                    )
                if kind == "external":
                    headers = _without_location(upstream_resp.headers)
                    headers["Location"] = resolved
                    return _shield_response(
                        upstream_resp.status_code,
                        upstream_resp.content,
                        upstream_resp.headers.get("content-type", "application/octet-stream"),
                        headers,
                        controls,
                        shield_id,
                    )

                current_url = resolved
                if method in ("POST", "PUT", "PATCH") and upstream_resp.status_code in (
                    301,
                    302,
                    303,
                ):
                    method = "GET"
                    body = None
            else:
                headers = _without_location(upstream_resp.headers)
                headers["Location"] = rewrite_shield_location(current_url, shield_id)
                return _shield_response(
                    upstream_resp.status_code,
                    upstream_resp.content,
                    upstream_resp.headers.get("content-type", "application/octet-stream"),
                    headers,
                    controls,
                    shield_id,
                )
    except HTTPException:
        raise
    except SSRFError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Could not reach origin website {shield_domain}: {exc}",
        ) from exc

    return _shield_response(
        upstream_resp.status_code,
        upstream_resp.content,
        upstream_resp.headers.get("content-type", "application/octet-stream"),
        upstream_resp.headers,
        controls,
        shield_id,
        html_context=(origin_url, validated.normalized_url),
        encoding=getattr(upstream_resp, "encoding", None),
        entry_path=entry_path,
    )


def evaluate_shield_impact(
    before_findings: Sequence[Any],
    controls: Dict[str, bool],
) -> Tuple[List[str], List[Any]]:
    resolved_codes: set[str] = set()
    for control_key, enabled in controls.items():
        if enabled and control_key in CONTROL_TO_CODES:
            resolved_codes.update(CONTROL_TO_CODES[control_key])

    fixed_codes: List[str] = []
    remaining: List[Any] = []
    for finding in before_findings:
        code = getattr(finding, "code", None)
        if code in resolved_codes:
            if code not in fixed_codes:
                fixed_codes.append(code)
        else:
            remaining.append(finding)

    return fixed_codes, remaining
