from __future__ import annotations

from typing import Any, Dict, List, Optional
import html as _html
import http.client
import random
import re
import socket
import ssl
import time
import urllib.error
import urllib.request

from .config import CONFIG, _DEFAULT_UA, _UA_POOL
from .url_template import FetchError, normalize_url

# ═══════════════════════════════════════════════════════════════
# HTTP FETCH ENGINE  (stdlib urllib)
# ═══════════════════════════════════════════════════════════════


def _ssl_context(verify: bool) -> ssl.SSLContext:
    if verify:
        return ssl.create_default_context()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx

def _describe_exc(e: BaseException) -> str:
    """Map low-level exceptions to short readable reasons."""
    if isinstance(e, FetchError):
        return str(e)
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTP {e.code}"
    if isinstance(e, urllib.error.URLError):
        r = e.reason
        if isinstance(r, ssl.SSLCertVerificationError):
            return f"TLS verify failed: {getattr(r, 'verify_message', r)}"
        if isinstance(r, ssl.SSLError):
            return f"TLS error: {getattr(r, 'reason', '') or r}"
        if isinstance(r, socket.gaierror):
            return "DNS resolution failed (host not found)"
        if isinstance(r, (socket.timeout, TimeoutError)):
            return "connection timed out"
        if isinstance(r, ConnectionRefusedError):
            return "connection refused"
        if isinstance(r, OSError) and getattr(r, "strerror", None):
            return f"network error: {r.strerror}"
        return f"network error: {r}"
    if isinstance(e, (socket.timeout, TimeoutError)):
        return "read timed out"
    if isinstance(e, ssl.SSLError):
        return f"TLS error: {getattr(e, 'reason', '') or e}"
    if isinstance(e, http.client.HTTPException):
        return f"malformed HTTP response: {e.__class__.__name__}"
    if isinstance(e, ConnectionResetError):
        return "connection reset by peer"
    if isinstance(e, ValueError):
        return f"invalid request: {e}"
    return f"{e.__class__.__name__}: {e}"

def _choose_ua() -> str:
    if CONFIG.get("random_agent"):
        return random.choice(_UA_POOL)
    return CONFIG.get("user_agent", _DEFAULT_UA)

def fetch(url: str, method: str = "GET",
          extra_headers: Optional[Dict[str, str]] = None,
          body: Optional[bytes] = None,
          follow: Optional[bool] = None,
          timeout: Optional[float] = None,
          verify: Optional[bool] = None,
          body_limit: Optional[int] = None) -> Dict[str, Any]:
    """
    Fetch a URL and return a response dict. Never raises: on failure the
    returned dict carries an 'error' key plus whatever partial data exists.
    """
    timeout    = float(timeout if timeout is not None else CONFIG["timeout"])
    verify     = CONFIG["verify_tls"] if verify is None else verify
    follow     = CONFIG["follow_redirects"] if follow is None else follow
    body_limit = int(body_limit if body_limit is not None else CONFIG["body_limit"])

    result: Dict[str, Any] = {
        "url": url, "final_url": url, "status": 0, "reason": "",
        "headers": [], "elapsed": 0.0, "body": "", "length": 0,
        "words": 0, "lines": 0, "title": "", "error": "",
        "method": method, "redirected": False, "location": "",
        "content_type": "",
    }
    try:
        norm = normalize_url(url)
        result["url"] = result["final_url"] = norm
    except ValueError as e:
        result["error"] = f"invalid URL: {e}"
        return result

    handlers: List[Any] = [urllib.request.HTTPSHandler(context=_ssl_context(verify))]
    if not follow:
        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):  # type: ignore[override]
                return None
        handlers.append(_NoRedirect())
    opener = urllib.request.build_opener(*handlers)

    hdrs = {
        "User-Agent": _choose_ua(),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.7",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }
    if extra_headers:
        for k, v in extra_headers.items():
            if v is None:
                hdrs.pop(k, None)
            else:
                hdrs[k] = v

    req = urllib.request.Request(result["url"], headers=hdrs, method=method, data=body)
    t0 = time.time()
    resp = None
    try:
        try:
            resp = opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as he:
            resp = he  # 3xx/4xx/5xx still carry headers/body
        result["status"]    = int(getattr(resp, "status", None) or resp.getcode() or 0)
        result["reason"]    = str(getattr(resp, "reason", "") or "")
        result["final_url"] = resp.geturl() or result["url"]
        result["redirected"] = (result["final_url"] != result["url"])
        msg = resp.headers if hasattr(resp, "headers") else resp.info()
        result["headers"]  = [(k, v) for k, v in msg.items()] if msg else []
        result["location"] = (msg.get("Location", "") if msg else "") or ""
        ctype = (msg.get("Content-Type", "") if msg else "") or ""
        result["content_type"] = ctype
        if method != "HEAD" and body_limit > 0:
            try:
                raw = resp.read(body_limit)
            except Exception:
                raw = b""
            cs = "utf-8"
            m = re.search(r"charset=([\w\-]+)", ctype or "", re.I)
            if m:
                cs = m.group(1)
            try:
                text = raw.decode(cs, "replace")
            except LookupError:
                text = raw.decode("utf-8", "replace")
            result["body"] = text
    except Exception as e:  # noqa: BLE001 — every failure becomes a clean line
        result["error"] = _describe_exc(e)
    finally:
        try:
            if resp is not None:
                resp.close()
        except Exception:
            pass
    result["elapsed"] = round(time.time() - t0, 3)
    _enrich_metrics(result)
    return result

def _enrich_metrics(result: Dict[str, Any]) -> None:
    body = result.get("body", "") or ""
    # Prefer declared Content-Length when present and body was capped.
    length = 0
    for k, v in result.get("headers", []):
        if k.lower() == "content-length":
            try:
                length = int(v.strip())
            except (TypeError, ValueError):
                length = 0
            break
    result["length"] = length or len(body.encode("utf-8", "replace"))
    result["words"]  = len(body.split())
    result["lines"]  = body.count("\n") + (1 if body else 0)
    result["title"]  = extract_title(body)

def extract_title(body: str) -> str:
    if not body:
        return ""
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if not m:
        return ""
    title = re.sub(r"\s+", " ", m.group(1)).strip()
    try:
        title = _html.unescape(title)
    except Exception:
        pass
    return title[:120]
