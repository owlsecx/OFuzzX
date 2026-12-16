from __future__ import annotations

from typing import Any, Dict, Optional
import html as _html
import urllib.parse

from .wordlists import WL_SSTI_CANARIES

# ═══════════════════════════════════════════════════════════════
# REFLECTION DETECTION
# ═══════════════════════════════════════════════════════════════


def detect_reflection(payload: str, body: str) -> Dict[str, Any]:
    """
    Report whether (and how) a payload is reflected in the response body.
    'raw' means the exact token is present un-encoded; 'encoded' means an
    HTML/URL-escaped form is present. Raw reflection of a markup-ish token
    is the signal worth a human look.
    """
    out = {"reflected": False, "raw": False, "encoded": False, "count": 0}
    if not payload or not body:
        return out
    count = body.count(payload)
    if count:
        out["reflected"] = True
        out["raw"] = True
        out["count"] = count
    # Check an HTML-escaped form.
    esc = _html.escape(payload, quote=True)
    if esc != payload and esc in body:
        out["reflected"] = True
        out["encoded"] = True
    # Check a URL-encoded form.
    enc = urllib.parse.quote(payload, safe="")
    if enc != payload and enc in body:
        out["reflected"] = True
        out["encoded"] = True
    return out

def detect_ssti(payload: str, body: str) -> Optional[str]:
    """If payload is a known SSTI canary and its evaluated result appears
    in the body, return the evaluated marker; else None."""
    for probe, expect in WL_SSTI_CANARIES:
        if payload == probe and expect in body and probe not in body:
            return expect
    return None
