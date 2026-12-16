from __future__ import annotations

from .common_job_config import build_baseline_interactive, configure_common
from .config import CONFIG
from .fuzz_runner import FuzzJob
from .interactive_helpers import choose_payloads, finalize_run, live_runner
from .plan_display import _show_plan
from .ui_primitives import ask, confirm, err, hint, print_header
from .url_template import inject_marker

# ═══════════════════════════════════════════════════════════════
# MODULE — PATH FUZZ
# ═══════════════════════════════════════════════════════════════


def module_path_fuzz() -> None:
    print_header("Path Fuzzing")
    hint(f"Place the marker where you want to inject, e.g. "
         f"https://site/{CONFIG['marker']}  or  https://site/api/{CONFIG['marker']}/info")
    url = ask("Target URL (with marker)")
    if not url:
        err("No URL given."); return
    marker = ask("Marker", CONFIG["marker"]) or CONFIG["marker"]
    if marker not in url:
        if confirm(f"Marker '{marker}' not found — append '/{marker}' to the path?",
                   default=True):
            url = url.rstrip("/") + "/" + marker
        else:
            err("No marker in template — aborting."); return
    job = FuzzJob()
    job.template = url
    job.marker = marker
    job.where = "path"
    configure_common(job)
    job.payloads = choose_payloads(default_keys=["paths"])
    if not job.payloads:
        return
    rd = ask("Recursion depth (0=off)", str(CONFIG["recursion_depth"]))
    try:
        job.recursion_depth = max(0, min(5, int(rd)))
    except ValueError:
        job.recursion_depth = 0
    _show_plan(job)
    if not confirm("Start fuzzing?", default=True):
        return
    control = inject_marker(job.template, job.marker, "")
    baseline = build_baseline_interactive(control, job)
    hits = live_runner(job, baseline, recurse=job.recursion_depth > 0)
    finalize_run(job, baseline, hits)
