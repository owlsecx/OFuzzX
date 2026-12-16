from __future__ import annotations

from typing import List, Tuple
import re

from .colour_design_system import C, color
from .common_job_config import build_baseline_interactive, configure_common
from .config import CONFIG
from .fuzz_runner import FuzzJob
from .hit_model import Hit
from .interactive_helpers import choose_payloads, finalize_run, live_runner
from .plan_display import _show_plan_multi
from .ui_primitives import ask, confirm, err, hint, info, print_header, section, warn
from .url_template import DEFAULT_MARKER_TOKEN, build_query_variants, inject_marker

# ═══════════════════════════════════════════════════════════════
# MODULE — PARAMETER FUZZ  (marker or auto-detect)
# ═══════════════════════════════════════════════════════════════


def module_param_fuzz() -> None:
    print_header("Parameter Fuzzing")
    hint("Two modes: (1) put the marker in a query value, or (2) let OFuzzX "
         "auto-detect existing params and fuzz each one.")
    url = ask("Target URL")
    if not url:
        err("No URL given."); return
    marker = ask("Marker", CONFIG["marker"]) or CONFIG["marker"]

    templates: List[Tuple[str, str]] = []  # (label, templated_url)
    if marker in url:
        templates.append(("marker", url))
    else:
        variants = build_query_variants(url)
        # Swap the internal marker token to the configured marker.
        variants = [(name, tpl.replace(DEFAULT_MARKER_TOKEN, marker)) for name, tpl in variants]
        if not variants:
            warn("No existing query parameters found and no marker present.")
            extra = ask("Add a parameter to fuzz (name)", "q")
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{extra}={marker}"
            templates.append((extra, url))
        else:
            section(f"Auto-detected {len(variants)} parameter(s)")
            for i, (name, _tpl) in enumerate(variants, 1):
                print(f"  {color(f'[{i}]', C.GREEN)}  {color(name, C.WHITE)}")
            print(f"  {color('[A]', C.CYAN)}  Fuzz ALL parameters")
            pick = ask("Choose parameter(s) (number/comma/A)", "A").strip().upper()
            if pick == "A":
                templates = variants
            else:
                for p in re.split(r"[,\s]+", pick):
                    if p.isdigit() and 1 <= int(p) <= len(variants):
                        templates.append(variants[int(p) - 1])
    if not templates:
        err("No templates to fuzz."); return

    job = FuzzJob()
    job.marker = marker
    job.where = "query"
    configure_common(job)
    job.payloads = choose_payloads(default_keys=["params", "xss"])
    if not job.payloads:
        return
    _show_plan_multi(job, [t for _n, t in templates])
    if not confirm("Start fuzzing?", default=True):
        return

    all_hits: List[Hit] = []
    for label, tpl in templates:
        job.template = tpl
        info(f"Parameter: {label}")
        control = inject_marker(tpl, marker, "")
        baseline = build_baseline_interactive(control, job)
        hits = live_runner(job, baseline, recurse=False)
        for h in hits:
            h.where = f"query:{label}"
        all_hits.extend(hits)
        last_baseline = baseline
    finalize_run(job, last_baseline, all_hits)
