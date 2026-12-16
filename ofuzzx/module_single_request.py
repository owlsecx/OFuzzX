from __future__ import annotations

from typing import Dict

from .baseline_scoring import Baseline
from .colour_design_system import C, color
from .error_signatures import scan_error_signatures
from .fuzz_runner import FuzzJob
from .hit_model import score_response
from .http_fetch import fetch
from .interactive_helpers import prompt_headers
from .report_export import report_to_txt
from .result_rendering import print_hit_detail
from .save_clipboard import _safe_name, offer_save
from .ui_primitives import ask, confirm, err, hint, print_header, section, spinner, ts_compact
from .url_template import host_of

# ═══════════════════════════════════════════════════════════════
# MODULE — SINGLE REQUEST TEST
# ═══════════════════════════════════════════════════════════════


def module_single_request() -> None:
    print_header("Single Request / Probe")
    hint("Send one request and view a full scored breakdown. Handy for "
         "sanity-checking a target before a full run.")
    url = ask("URL")
    if not url:
        err("No URL given."); return
    method = ask("Method", "GET").upper() or "GET"
    headers: Dict[str, str] = {}
    if confirm("Add headers?", default=False):
        headers = prompt_headers()
    resp = spinner("fetching", fetch, url, method, headers or None)
    if resp.get("error"):
        err(f"Request failed: {resp['error']}"); return
    baseline = Baseline()
    hit = score_response("", resp, baseline, where="single")
    print_hit_detail(hit)
    section("Response headers")
    for k, v in resp.get("headers", [])[:40]:
        print(f"    {color(k + ':', C.CYAN)} {color(str(v)[:90], C.WHITE)}")
    sigs = scan_error_signatures(resp.get("body", ""))
    if sigs:
        section("Error signatures detected")
        for s in sigs:
            print(f"    [{color(s['category'], C.ORANGE)}] {color(s['excerpt'], C.DIM)}")
    print()
    offer_save(report_to_txt(FuzzJob(), baseline, [hit], only_interesting=False),
               f"ofuzzx-probe-{_safe_name(host_of(url))}-{ts_compact()}.txt")
