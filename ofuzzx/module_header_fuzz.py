from __future__ import annotations

from .baseline_scoring import calibrate_baseline
from .common_job_config import configure_common
from .config import CONFIG
from .fuzz_runner import FuzzJob
from .interactive_helpers import choose_payloads, finalize_run, live_runner
from .plan_display import _show_plan
from .ui_primitives import ask, confirm, err, hint, ok, print_header, spinner
from .url_template import inject_marker

# ═══════════════════════════════════════════════════════════════
# MODULE — HEADER FUZZ
# ═══════════════════════════════════════════════════════════════


def module_header_fuzz() -> None:
    print_header("Header Fuzzing")
    hint("Fuzz a header value, e.g. 'X-Forwarded-For: FUZZ' or "
         "'User-Agent: Mozilla/5.0 FUZZ'. Useful for header-based routing, "
         "SSRF canaries and WAF bypass research.")
    url = ask("Target URL")
    if not url:
        err("No URL given."); return
    marker = ask("Marker", CONFIG["marker"]) or CONFIG["marker"]
    htpl = ask("Header template (Name: value with marker)",
               f"X-Forwarded-For: {marker}")
    if marker not in htpl:
        err("Marker must appear in the header value."); return
    job = FuzzJob()
    job.template = url
    job.marker = marker
    job.where = "header"
    job.header_template = htpl
    configure_common(job)
    job.payloads = choose_payloads(default_keys=["xss", "traversal"])
    if not job.payloads:
        return
    _show_plan(job)
    if not confirm("Start fuzzing?", default=True):
        return
    # Baseline uses the header with an empty payload.
    name, _, val = htpl.partition(":")
    ctrl_headers = dict(job.headers)
    ctrl_headers[name.strip()] = inject_marker(val.strip(), marker, "")
    baseline = spinner("calibrating baseline", calibrate_baseline, url,
                       job.method, ctrl_headers, None)
    if baseline.calibrated:
        ok(f"Baseline: status={baseline.status} length={baseline.length:,}")
    hits = live_runner(job, baseline, recurse=False)
    finalize_run(job, baseline, hits)
