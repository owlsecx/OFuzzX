from __future__ import annotations

from .common_job_config import build_baseline_interactive
from .config import CONFIG
from .fuzz_runner import FuzzJob
from .interactive_helpers import _parse_hide_codes, finalize_run, live_runner, prompt_mutations
from .mutation_engine import apply_mutations
from .plan_display import _show_plan
from .ui_primitives import ask, confirm, err, hint, print_header
from .url_template import normalize_url
from .wordlists import WL_PATHS

# ═══════════════════════════════════════════════════════════════
# MODULE — QUICK SCAN  (interesting-paths sweep)
# ═══════════════════════════════════════════════════════════════


def module_quick_scan() -> None:
    print_header("Quick Scan")
    hint("Appends the built-in 'interesting paths' list to a base URL and "
         "surfaces anomalies vs a calibrated baseline. A fast first look.")
    url = ask("Base URL (no marker needed)")
    if not url:
        err("No URL given."); return
    try:
        base = normalize_url(url)
    except ValueError as e:
        err(f"Invalid URL: {e}"); return
    marker = CONFIG["marker"]
    job = FuzzJob()
    job.template = base.rstrip("/") + "/" + marker
    job.marker = marker
    job.where = "path"
    job.method = "GET"
    job.threads = CONFIG["threads"]
    job.rate = CONFIG["rate_limit"]
    job.follow = CONFIG["follow_redirects"]
    job.verify = CONFIG["verify_tls"]
    job.min_score = 15
    job.hide_codes = _parse_hide_codes(str(CONFIG.get("hide_codes", "404")))
    job.payloads = list(WL_PATHS)
    if confirm("Expand with mutations?", default=False):
        muts = prompt_mutations()
        if muts:
            job.payloads = apply_mutations(job.payloads, muts, cap=20000)
    _show_plan(job)
    if not confirm("Start quick scan?", default=True):
        return
    baseline = build_baseline_interactive(base, job)
    hits = live_runner(job, baseline, recurse=False)
    finalize_run(job, baseline, hits)
