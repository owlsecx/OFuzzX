from __future__ import annotations

from typing import Callable, List, Optional

from .baseline_scoring import Baseline
from .fuzz_runner import FuzzJob, run_fuzz
from .hit_model import Hit
from .ui_primitives import info
from .wordlist_loading import dedupe_keep_order

# ═══════════════════════════════════════════════════════════════
# LIGHT RECURSION
# ═══════════════════════════════════════════════════════════════


def discover_directories(hits: List[Hit]) -> List[str]:
    """From a set of hits, return URLs that look like browsable dirs."""
    dirs: List[str] = []
    for h in hits:
        if h.error or not h.interesting:
            continue
        if h.status in (301, 302, 307, 308) and h.location.endswith("/"):
            dirs.append(h.location)
        elif h.status in (200, 403) and h.url.endswith("/"):
            dirs.append(h.url)
        elif h.status in (301, 302) and h.url.endswith("/"):
            dirs.append(h.url)
    return dedupe_keep_order(dirs)

def recurse_fuzz(seed_job: FuzzJob, baseline: Baseline, roots: List[str],
                 payloads: List[str], depth: int,
                 on_hit: Optional[Callable[[Hit], None]] = None,
                 on_progress: Optional[Callable[[int, int], None]] = None,
                 stop_flag: Optional[Callable[[], bool]] = None) -> List[Hit]:
    """
    Depth-limited recursion. For each discovered directory root, fuzz the
    same payload list appended to that root, then recurse into any new
    directories found, up to 'depth' levels.
    """
    all_hits: List[Hit] = []
    current_roots = list(roots)
    visited: set = set()
    level = 0
    while current_roots and level < depth:
        level += 1
        next_roots: List[str] = []
        for root in current_roots:
            if root in visited:
                continue
            visited.add(root)
            sub = FuzzJob()
            sub.__dict__.update(seed_job.__dict__)
            sub.template = root.rstrip("/") + "/" + seed_job.marker
            sub.payloads = payloads
            sub.where = "path"
            sub.recursion_depth = 0
            info(f"Recursing (L{level}) into {root}")
            sub_hits = run_fuzz(sub, baseline, on_hit=on_hit,
                                on_progress=on_progress, stop_flag=stop_flag)
            all_hits.extend(sub_hits)
            for d in discover_directories(sub_hits):
                if d not in visited:
                    next_roots.append(d)
            if stop_flag and stop_flag():
                return all_hits
        current_roots = dedupe_keep_order(next_roots)
    return all_hits
