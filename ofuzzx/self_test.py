from __future__ import annotations

from typing import List, Tuple
import json

from .baseline_scoring import Baseline, size_delta_pct
from .colour_design_system import C, color
from .error_signatures import scan_error_signatures
from .fuzz_runner import FuzzJob
from .hit_model import decide_interesting, score_response
from .http_fetch import extract_title
from .mutation_engine import _mut_nullbyte, apply_mutations
from .reflection import detect_reflection, detect_ssti
from .report_export import report_to_csv, report_to_json, report_to_txt
from .ui_primitives import err, ok, print_header
from .url_template import DEFAULT_MARKER_TOKEN, build_query_variants, count_markers, inject_marker, normalize_url
from .wordlists import WORDLIST_REGISTRY, builtin_wordlist

# ═══════════════════════════════════════════════════════════════
# SELF-TEST  (offline sanity checks, no network)
# ═══════════════════════════════════════════════════════════════


def run_self_test(verbose: bool = True) -> bool:
    """Offline checks of the core logic. Returns True if all pass."""
    results: List[Tuple[str, bool, str]] = []

    def check(name: str, cond: bool, detail: str = "") -> None:
        results.append((name, bool(cond), detail))

    # Marker injection
    t = "https://x/api/FUZZ/info"
    check("inject_marker", inject_marker(t, "FUZZ", "admin") == "https://x/api/admin/info")
    check("count_markers", count_markers("a/FUZZ/b/FUZZ", "FUZZ") == 2)

    # Query variant auto-detection
    variants = build_query_variants("https://x/s?a=1&b=2")
    check("build_query_variants count", len(variants) == 2)
    ok_tpl = any(DEFAULT_MARKER_TOKEN in v for _n, v in variants)
    check("build_query_variants marker", ok_tpl)

    # Mutations
    muts = apply_mutations(["Ab"], ["case", "urlencode"])
    check("mutation expands", len(muts) > 1)
    check("double encode", "%2520" in "".join(apply_mutations(["a b"], ["double"]))
          or any("%25" in m for m in apply_mutations(["a b"], ["double"])))
    check("nullbyte mutator", any("%00" in m for m in _mut_nullbyte("x")))

    # Title extraction
    check("extract_title", extract_title("<html><title>Hi &amp; Bye</title>") == "Hi & Bye")

    # Reflection
    r = detect_reflection("<ofzx>", "prefix <ofzx> suffix")
    check("reflection raw", r["reflected"] and r["raw"])
    r2 = detect_reflection("<ofzx>", "prefix &lt;ofzx&gt; suffix")
    check("reflection encoded", r2["reflected"] and r2["encoded"] and not r2["raw"])

    # SSTI detection
    check("detect_ssti", detect_ssti("{{1337*1338}}", "result=1789306 ok") == "1789306")
    check("detect_ssti negative", detect_ssti("{{1337*1338}}", "no eval {{1337*1338}}") is None)

    # Error signatures
    sig = scan_error_signatures("Warning: mysql_fetch_array() expects")
    check("error signature sql", any(s["category"] == "sql" for s in sig))
    sig2 = scan_error_signatures("Traceback (most recent call last):")
    check("error signature stack", any(s["category"] == "stack" for s in sig2))

    # Baseline / scoring
    b = Baseline()
    b.calibrated = True
    b.status = 200
    b.length = 1000
    resp = {"status": 500, "length": 1000, "words": 10, "lines": 3,
            "title": "", "elapsed": 0.1, "error": "", "body": "boom",
            "final_url": "https://x/boom", "url": "https://x/boom",
            "redirected": False, "location": "", "content_type": "text/html"}
    hit = score_response("boom", resp, b)
    check("score status change", hit.score >= 30)
    check("decide_interesting", decide_interesting(hit, b, 15))

    # size_delta
    check("size_delta_pct", abs(size_delta_pct(100, 150) - 50.0) < 0.001)

    # Soft-404 suppression
    b2 = Baseline(); b2.calibrated = True; b2.status = 200; b2.length = 500
    b2.soft404_status = 200; b2.soft404_length = 300
    resp2 = dict(resp); resp2.update({"status": 200, "length": 300})
    hit2 = score_response("x", resp2, b2)
    check("soft404 suppressed", not decide_interesting(hit2, b2, 15))

    # Report serialization
    job = FuzzJob(); job.template = "https://x/FUZZ"; job.payloads = ["a"]
    js = report_to_json(job, b, [hit])
    check("json report parses", json.loads(js)["summary"]["total"] == 1)
    csvd = report_to_csv(job, b, [hit], only_interesting=False)
    check("csv report rows", csvd.count("\n") >= 2)
    txt = report_to_txt(job, b, [hit], only_interesting=False)
    check("txt report", "OFuzzX" in txt)

    # Wordlists present
    check("wordlists loaded", all(len(builtin_wordlist(k)) > 0 for k in WORDLIST_REGISTRY))

    # URL normalize
    check("normalize adds scheme", normalize_url("example.com").startswith("https://"))

    passed = sum(1 for _n, c, _d in results if c)
    total = len(results)
    if verbose:
        print_header("OFuzzX Self-Test")
        for name, cond, detail in results:
            tag = color("[✔]", C.GREEN) if cond else color("[✘]", C.RED + C.BOLD)
            line = f"  {tag} {name}"
            if not cond and detail:
                line += color(f"  ({detail})", C.DIM)
            print(line)
        print()
        if passed == total:
            ok(f"All {total} checks passed.")
        else:
            err(f"{total - passed} of {total} checks FAILED.")
    return passed == total
