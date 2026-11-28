from __future__ import annotations

from typing import Any, Dict, List, Sequence, Tuple
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup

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


def build_hardened_headers(controls: Dict[str, bool]) -> Dict[str, str]:
    headers: Dict[str, str] = {"X-CyberGuard-Shield": "active"}

    if controls.get("hsts"):
        headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

    if controls.get("csp"):
        headers["Content-Security-Policy"] = (
            "default-src 'self' https: data:; "
            "script-src 'self' 'unsafe-inline' https:; "
            "style-src 'self' 'unsafe-inline' https:; "
            "img-src 'self' https: data:; "
            "font-src 'self' https: data:; "
            "object-src 'none'; "
            "frame-ancestors 'self'; "
            "base-uri 'self' https:"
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


def harden_html_body(
    html: str,
    origin_url: str,
    fix_html: bool,
    shield_prefix: str | None = None,
) -> str:
    soup = BeautifulSoup(html, "html.parser")
    origin_parsed = urlparse(origin_url)
    origin_host = origin_parsed.netloc.lower()

    if fix_html:
        for form in soup.find_all("form", action=True):
            if isinstance(form["action"], str) and form["action"].lower().startswith("http://"):
                form["action"] = "https://" + form["action"][7:]
        for tag in soup.find_all(["script", "iframe"], src=True):
            if isinstance(tag["src"], str) and tag["src"].lower().startswith("http://"):
                tag["src"] = "https://" + tag["src"][7:]

    # Keep same-domain navigation inside the live Edge Shield when users click links
    if shield_prefix:
        prefix = shield_prefix.rstrip("/")
        for anchor in soup.find_all("a", href=True):
            href = anchor["href"]
            if not isinstance(href, str):
                continue
            trimmed = href.strip()
            if not trimmed or trimmed.startswith(("#", "mailto:", "tel:", "javascript:")):
                continue
            resolved = urljoin(origin_url.rstrip("/") + "/", trimmed)
            parsed = urlparse(resolved)
            if parsed.scheme in ("http", "https") and parsed.netloc.lower() == origin_host:
                rel_path = parsed.path.lstrip("/")
                query_part = f"?{parsed.query}" if parsed.query else ""
                frag_part = f"#{parsed.fragment}" if parsed.fragment else ""
                anchor["href"] = f"{prefix}/{rel_path}{query_part}{frag_part}"

    head = soup.find("head")
    if head and not head.find("base"):
        base_tag = soup.new_tag("base", href=origin_url.rstrip("/") + "/")
        head.insert(0, base_tag)

    return str(soup)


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
