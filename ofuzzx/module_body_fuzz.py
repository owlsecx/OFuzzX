from __future__ import annotations

from typing import List

from .baseline_scoring import calibrate_baseline
from .config import CONFIG
from .fuzz_runner import FuzzJob
from .interactive_helpers import _parse_hide_codes, choose_payloads, finalize_run, live_runner, prompt_headers
from .plan_display import _show_plan
from .ui_primitives import ask, ask_raw, confirm, err, hint, info, ok, print_header, spinner
from .url_template import inject_marker

# ═══════════════════════════════════════════════════════════════
# MODULE — BODY FUZZ
# ═══════════════════════════════════════════════════════════════


def module_body_fuzz() -> None:
    print_header("Body Fuzzing")
    hint("Fuzz a request body (POST/PUT). Put the marker in the body, e.g. "
         "'{\"q\": \"FUZZ\"}' or 'user=admin&pass=FUZZ'.")
    url = ask("Target URL")
    if not url:
        err("No URL given."); return
    marker = ask("Marker", CONFIG["marker"]) or CONFIG["marker"]
    method = ask("HTTP method", "POST").upper() or "POST"
    ctype = ask("Content-Type", "application/x-www-form-urlencoded")
    print()
    info("Enter body template (with marker). Blank line to finish.")
    lines: List[str] = []
    while True:
        ln = ask_raw("body")
        if ln == "" and lines:
            break
        if ln == "" and not lines:
            err("Body required."); continue
        lines.append(ln)
    body_tpl = "\n".join(lines) if len(lines) > 1 else (lines[0] if lines else "")
    if marker not in body_tpl:
        err("Marker must appear in the body."); return
    job = FuzzJob()
    job.template = url
    job.marker = marker
    job.method = method
    job.where = "body"
    job.body_template = body_tpl
    job.headers = {"Content-Type": ctype}
    if confirm("Add more custom headers?", default=False):
        job.headers.update(prompt_headers())
    # job method already set; configure remaining knobs without re-asking method
    _configure_body_knobs(job)
    job.payloads = choose_payloads(default_keys=["xss", "ssti", "params"])
    if not job.payloads:
        return
    _show_plan(job)
    if not confirm("Start fuzzing?", default=True):
        return
    ctrl_body = inject_marker(body_tpl, marker, "").encode("utf-8", "replace")
    baseline = spinner("calibrating baseline", calibrate_baseline, url,
                       method, job.headers, ctrl_body)
    if baseline.calibrated:
        ok(f"Baseline: status={baseline.status} length={baseline.length:,}")
    hits = live_runner(job, baseline, recurse=False)
    finalize_run(job, baseline, hits)

def _configure_body_knobs(job: FuzzJob) -> None:
    t = ask("Threads", str(CONFIG["threads"]))
    try:
        job.threads = max(1, min(100, int(t)))
    except ValueError:
        job.threads = CONFIG["threads"]
    r = ask("Rate limit (req/s, 0=unlimited)", str(CONFIG["rate_limit"]))
    try:
        job.rate = max(0.0, float(r))
    except ValueError:
        job.rate = CONFIG["rate_limit"]
    job.follow = confirm("Follow redirects?", default=CONFIG["follow_redirects"])
    job.verify = not confirm("Ignore TLS verification? (lab only)",
                             default=not CONFIG["verify_tls"])
    ms = ask("Minimum interesting score", "15")
    try:
        job.min_score = max(0, int(ms))
    except ValueError:
        job.min_score = 15
    job.hide_codes = _parse_hide_codes(ask("Hide status codes (comma)",
                                           str(CONFIG.get("hide_codes", "404"))))
