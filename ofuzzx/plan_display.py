from __future__ import annotations

from typing import List

from .colour_design_system import C, color
from .fuzz_runner import FuzzJob
from .ui_primitives import section

# ═══════════════════════════════════════════════════════════════
# PLAN DISPLAY
# ═══════════════════════════════════════════════════════════════


def _show_plan(job: FuzzJob) -> None:
    section("Run plan")
    for k, v in job.summary():
        print(f"    {color(f'{k:<17}:', C.CYAN)} {color(v, C.WHITE)}")

def _show_plan_multi(job: FuzzJob, templates: List[str]) -> None:
    section("Run plan")
    print(f"    {color('Templates        :', C.CYAN)} {color(str(len(templates)), C.WHITE)}")
    for t in templates[:6]:
        print(f"      {color('·', C.DIM)} {color(t[:66], C.DIM)}")
    if len(templates) > 6:
        print(f"      {color(f'… +{len(templates)-6} more', C.DIM)}")
    for k, v in job.summary():
        if k == "Template":
            continue
        print(f"    {color(f'{k:<17}:', C.CYAN)} {color(v, C.WHITE)}")
