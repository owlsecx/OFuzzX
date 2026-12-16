from __future__ import annotations

from collections import Counter
from typing import Any, Dict, Optional
import random
import re
import string

from .http_fetch import fetch
from .url_template import base_dir_of

# ═══════════════════════════════════════════════════════════════
# BASELINE CALIBRATION & RESPONSE SCORING
# ═══════════════════════════════════════════════════════════════


class Baseline:
    """
    A control profile built from one or more non-fuzzed requests. It
    records the typical status, body length, word count and title so the
    scorer can tell a genuine anomaly from normal variation. It also
    captures a 'random-404' fingerprint to spot soft-404 pages.
    """

    def __init__(self) -> None:
        self.status: int = 0
        self.length: int = 0
        self.words: int = 0
        self.title: str = ""
        self.body_sample: str = ""
        self.soft404_status: int = 0
        self.soft404_length: int = 0
        self.soft404_title: str = ""
        self.calibrated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status, "length": self.length, "words": self.words,
            "title": self.title, "soft404_status": self.soft404_status,
            "soft404_length": self.soft404_length, "soft404_title": self.soft404_title,
            "calibrated": self.calibrated,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Baseline":
        b = cls()
        b.status = int(d.get("status", 0))
        b.length = int(d.get("length", 0))
        b.words = int(d.get("words", 0))
        b.title = str(d.get("title", ""))
        b.soft404_status = int(d.get("soft404_status", 0))
        b.soft404_length = int(d.get("soft404_length", 0))
        b.soft404_title = str(d.get("soft404_title", ""))
        b.calibrated = bool(d.get("calibrated", False))
        return b

def calibrate_baseline(control_url: str, method: str = "GET",
                       headers: Optional[Dict[str, str]] = None,
                       body: Optional[bytes] = None) -> Baseline:
    """
    Build a baseline by requesting the control URL and a deliberately
    bogus sibling (for soft-404 fingerprinting).
    """
    b = Baseline()
    ctrl = fetch(control_url, method=method, extra_headers=headers, body=body)
    if ctrl.get("error"):
        return b
    b.status = ctrl["status"]
    b.length = ctrl["length"]
    b.words = ctrl["words"]
    b.title = ctrl["title"]
    b.body_sample = (ctrl.get("body", "") or "")[:2000]
    # Soft-404 probe: request an almost-certainly-absent path.
    rnd = "ofzx-" + "".join(random.choice(string.ascii_lowercase) for _ in range(12))
    probe_url = base_dir_of(control_url) + rnd
    bogus = fetch(probe_url, method="GET")
    if not bogus.get("error"):
        b.soft404_status = bogus["status"]
        b.soft404_length = bogus["length"]
        b.soft404_title = bogus["title"]
    b.calibrated = True
    return b

def size_delta_pct(baseline_len: int, observed_len: int) -> float:
    if baseline_len <= 0:
        return 100.0 if observed_len > 0 else 0.0
    return abs(observed_len - baseline_len) / float(baseline_len) * 100.0

def extract_keywords(body: str, top: int = 40) -> set:
    """A crude bag of alphabetic tokens for 'new keyword' detection."""
    if not body:
        return set()
    text = re.sub(r"<[^>]+>", " ", body)
    toks = re.findall(r"[A-Za-z]{4,}", text.lower())
    common = Counter(toks).most_common(top)
    return {t for t, _c in common}
