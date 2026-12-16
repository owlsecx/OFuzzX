from __future__ import annotations

from .baseline_scoring import Baseline, calibrate_baseline
from .config import CONFIG
from .fuzz_runner import FuzzJob
from .interactive_helpers import _parse_hide_codes, prompt_headers
from .ui_primitives import ask, confirm, info, ok, spinner, warn

# ═══════════════════════════════════════════════════════════════
# COMMON JOB CONFIGURATION
# ═══════════════════════════════════════════════════════════════


def configure_common(job: FuzzJob) -> None:
    """Prompt for method, headers, threads, rate, redirects, verify, hide."""
    job.method = ask("HTTP method", CONFIG["method"]).upper() or "GET"
    if confirm("Add custom headers / cookies?", default=False):
        job.headers = prompt_headers()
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
    if not job.verify:
        warn("TLS verification disabled — use only for lab/internal targets.")
    ms = ask("Minimum interesting score", "15")
    try:
        job.min_score = max(0, int(ms))
    except ValueError:
        job.min_score = 15
    job.hide_codes = _parse_hide_codes(ask("Hide status codes (comma)",
                                           str(CONFIG.get("hide_codes", "404"))))

def build_baseline_interactive(control_url: str, job: FuzzJob) -> Baseline:
    print()
    info("Calibrating baseline against a control request…")
    b = spinner("calibrating baseline", calibrate_baseline, control_url,
                job.method, job.headers or None,
                job.body_template.encode() if job.body_template else None)
    if b.calibrated:
        ok(f"Baseline: status={b.status} length={b.length:,} words={b.words} "
           f"soft404={b.soft404_status or 'n/a'}")
    else:
        warn("Baseline calibration failed (control unreachable) — scoring without it.")
    return b
