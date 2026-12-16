from __future__ import annotations

from typing import Any, Dict, List
import csv
import io
import json

from .identity_constants import __author__, __version__, __website__
from .baseline_scoring import Baseline
from .config import CONFIG
from .fuzz_runner import FuzzJob
from .hit_model import Hit
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# REPORT EXPORT  (TXT / CSV / JSON)
# ═══════════════════════════════════════════════════════════════


def report_meta(job: FuzzJob) -> Dict[str, Any]:
    return {
        "tool": "OFuzzX", "version": __version__, "author": __author__,
        "website": __website__, "generated": stamp(CONFIG.get("utc_timestamps", False)),
        "template": job.template, "marker": job.marker, "method": job.method,
        "where": job.where, "payloads": len(job.payloads),
    }

def report_to_txt(job: FuzzJob, baseline: Baseline, hits: List[Hit],
                  only_interesting: bool = True) -> str:
    out = io.StringIO()
    m = report_meta(job)
    out.write("=" * 64 + "\n")
    out.write(f" OFuzzX v{__version__} — HTTP Parameter & Path Fuzzer report\n")
    out.write(f" {m['website']}  ·  authorized testing only\n")
    out.write("=" * 64 + "\n")
    out.write(f"Generated : {m['generated']}\n")
    out.write(f"Template  : {m['template']}\n")
    out.write(f"Marker    : {m['marker']}    Method: {m['method']}    Where: {m['where']}\n")
    out.write(f"Payloads  : {m['payloads']}\n")
    if baseline.calibrated:
        out.write(f"Baseline  : status={baseline.status} length={baseline.length} "
                  f"words={baseline.words} soft404={baseline.soft404_status}\n")
    out.write("-" * 64 + "\n")
    shown = [h for h in hits if (h.interesting or not only_interesting)]
    shown.sort(key=lambda h: h.score, reverse=True)
    out.write(f"Interesting hits: {sum(1 for h in hits if h.interesting)} / {len(hits)} total\n\n")
    for h in shown:
        out.write(f"[{h.score:>3}] {h.status or 'ERR':<4} len={h.length:<8} "
                  f"words={h.words:<6} {h.payload}\n")
        out.write(f"       URL: {h.url}\n")
        if h.title:
            out.write(f"       Title: {h.title}\n")
        if h.ssti:
            out.write(f"       SSTI: evaluated -> {h.ssti}\n")
        if h.reflected:
            out.write(f"       Reflected: {'raw' if h.reflect_raw else 'encoded'}\n")
        for s in h.signatures:
            out.write(f"       Signal[{s['category']}]: {s['excerpt']}\n")
        if h.reasons:
            out.write(f"       Reasons: {'; '.join(h.reasons)}\n")
        if h.error:
            out.write(f"       Error: {h.error}\n")
        out.write("\n")
    return out.getvalue()

def report_to_csv(job: FuzzJob, baseline: Baseline, hits: List[Hit],
                  only_interesting: bool = True) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["score", "status", "length", "words", "lines", "elapsed",
                "payload", "url", "title", "reflected", "reflect_raw",
                "ssti", "signatures", "redirected", "location", "where",
                "interesting", "error"])
    shown = [h for h in hits if (h.interesting or not only_interesting)]
    shown.sort(key=lambda h: h.score, reverse=True)
    for h in shown:
        sigs = "|".join(f"{s['category']}:{s['pattern']}" for s in h.signatures)
        w.writerow([h.score, h.status, h.length, h.words, h.lines, h.elapsed,
                    h.payload, h.url, h.title, int(h.reflected), int(h.reflect_raw),
                    h.ssti, sigs, int(h.redirected), h.location, h.where,
                    int(h.interesting), h.error])
    return buf.getvalue()

def report_to_json(job: FuzzJob, baseline: Baseline, hits: List[Hit],
                   only_interesting: bool = True) -> str:
    shown = [h for h in hits if (h.interesting or not only_interesting)]
    shown.sort(key=lambda h: h.score, reverse=True)
    doc = {
        "meta": report_meta(job),
        "baseline": baseline.to_dict(),
        "summary": {
            "total": len(hits),
            "interesting": sum(1 for h in hits if h.interesting),
            "errors": sum(1 for h in hits if h.error),
        },
        "hits": [h.to_dict() for h in shown],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)
