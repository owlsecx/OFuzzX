from __future__ import annotations

from typing import Any, Dict, List, Optional

from .baseline_scoring import Baseline, extract_keywords, size_delta_pct
from .config import CONFIG
from .error_signatures import scan_error_signatures
from .reflection import detect_reflection, detect_ssti

# ═══════════════════════════════════════════════════════════════
# HIT MODEL & SCORING
# ═══════════════════════════════════════════════════════════════


class Hit:
    """A single scored fuzz result."""

    __slots__ = (
        "payload", "url", "status", "length", "words", "lines", "title",
        "elapsed", "error", "reflected", "reflect_raw", "ssti", "signatures",
        "score", "reasons", "interesting", "redirected", "location",
        "content_type", "depth", "where",
    )

    def __init__(self) -> None:
        self.payload = ""
        self.url = ""
        self.status = 0
        self.length = 0
        self.words = 0
        self.lines = 0
        self.title = ""
        self.elapsed = 0.0
        self.error = ""
        self.reflected = False
        self.reflect_raw = False
        self.ssti = ""
        self.signatures: List[Dict[str, str]] = []
        self.score = 0
        self.reasons: List[str] = []
        self.interesting = False
        self.redirected = False
        self.location = ""
        self.content_type = ""
        self.depth = 0
        self.where = "path"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "payload": self.payload, "url": self.url, "status": self.status,
            "length": self.length, "words": self.words, "lines": self.lines,
            "title": self.title, "elapsed": self.elapsed, "error": self.error,
            "reflected": self.reflected, "reflect_raw": self.reflect_raw,
            "ssti": self.ssti, "signatures": self.signatures, "score": self.score,
            "reasons": self.reasons, "interesting": self.interesting,
            "redirected": self.redirected, "location": self.location,
            "content_type": self.content_type, "depth": self.depth,
            "where": self.where,
        }

def score_response(payload: str, resp: Dict[str, Any], baseline: Baseline,
                   where: str = "path", depth: int = 0,
                   baseline_keywords: Optional[set] = None) -> Hit:
    """Score one HTTP response against the baseline into a Hit."""
    h = Hit()
    h.payload = payload
    h.url = resp.get("final_url") or resp.get("url", "")
    h.status = int(resp.get("status", 0))
    h.length = int(resp.get("length", 0))
    h.words = int(resp.get("words", 0))
    h.lines = int(resp.get("lines", 0))
    h.title = resp.get("title", "")
    h.elapsed = float(resp.get("elapsed", 0.0))
    h.error = resp.get("error", "")
    h.redirected = bool(resp.get("redirected"))
    h.location = resp.get("location", "")
    h.content_type = resp.get("content_type", "")
    h.where = where
    h.depth = depth

    if h.error:
        h.reasons.append(f"error: {h.error}")
        return h

    body = resp.get("body", "") or ""

    # Reflection
    refl = detect_reflection(payload, body)
    h.reflected = refl["reflected"]
    h.reflect_raw = refl["raw"]

    # SSTI canary evaluation
    ev = detect_ssti(payload, body)
    if ev:
        h.ssti = ev

    # Error signatures
    h.signatures = scan_error_signatures(body)

    score = 0
    reasons: List[str] = []

    if baseline.calibrated:
        # Status change vs baseline
        if h.status and h.status != baseline.status:
            score += 30
            reasons.append(f"status {h.status} ≠ baseline {baseline.status}")
        # Size delta
        delta = size_delta_pct(baseline.length, h.length)
        thresh = float(CONFIG.get("size_delta_pct", 25.0))
        if delta >= thresh and baseline.length > 0:
            score += min(25, int(delta / 4))
            reasons.append(f"size Δ {delta:.0f}% vs baseline")
        # Soft-404 detection: looks like the known not-found page
        if (baseline.soft404_status and h.status == baseline.soft404_status and
                baseline.soft404_length and
                abs(h.length - baseline.soft404_length) <= max(8, baseline.soft404_length * 0.02)):
            score -= 20
            reasons.append("matches soft-404 profile")
    else:
        if h.status and h.status not in (404,):
            score += 5

    # Status-based interest
    if h.status in (200, 201, 202, 203, 206):
        score += 8
    elif h.status in (301, 302, 303, 307, 308):
        score += 10
        reasons.append(f"redirect → {h.location[:60]}")
    elif h.status in (401, 403):
        score += 18
        reasons.append("auth / forbidden boundary")
    elif h.status in (500, 502, 503):
        score += 22
        reasons.append("server error triggered")

    # Reflection weight
    if h.reflect_raw:
        score += 25
        reasons.append("payload reflected un-encoded")
    elif h.reflected:
        score += 6
        reasons.append("payload reflected (encoded)")

    # SSTI canary
    if h.ssti:
        score += 45
        reasons.append(f"SSTI canary evaluated → {h.ssti}")

    # Error signatures
    if h.signatures:
        cats = sorted({s["category"] for s in h.signatures})
        score += 20 + 6 * len(cats)
        reasons.append("error signature(s): " + ", ".join(cats))

    # New keyword emergence vs baseline body
    if baseline_keywords is not None and body:
        kw = extract_keywords(body)
        new = kw - baseline_keywords
        if len(new) >= 8:
            score += 6
            reasons.append(f"{len(new)} new keywords")

    h.score = max(0, score)
    h.reasons = reasons
    return h

def decide_interesting(hit: Hit, baseline: Baseline, min_score: int = 15,
                       hide_codes: Optional[set] = None) -> bool:
    """Final gate: is this hit worth showing?"""
    if hit.error:
        return False
    if hide_codes and hit.status in hide_codes:
        return False
    if hit.ssti or hit.reflect_raw or hit.signatures:
        return True
    if "matches soft-404 profile" in hit.reasons:
        return False
    return hit.score >= min_score
