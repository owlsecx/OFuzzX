from __future__ import annotations

from typing import Dict, List, Optional, Tuple
import re
import sys
import time

from .baseline_scoring import Baseline
from .colour_design_system import C, color, terminal_width
from .fuzz_runner import FuzzJob, run_fuzz
from .hit_model import Hit
from .mutation_engine import _MUTATION_KEYS, apply_mutations
from .recursion import discover_directories, recurse_fuzz
from .result_rendering import print_hit_detail, render_hits_table
from .save_clipboard import offer_clipboard_urls, offer_export
from .ui_primitives import ask, ask_raw, confirm, err, hint, info, ok, progress_bar, section, warn
from .wordlist_loading import dedupe_keep_order, load_wordlist_file
from .wordlists import WORDLIST_REGISTRY

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE HELPERS
# ═══════════════════════════════════════════════════════════════


def parse_header_line(line: str) -> Optional[Tuple[str, str]]:
    """Parse a 'Name: value' header line."""
    if ":" not in line:
        return None
    name, _, val = line.partition(":")
    name = name.strip()
    if not name:
        return None
    return name, val.strip()

def prompt_headers() -> Dict[str, str]:
    """Collect zero or more custom headers / cookies from the user."""
    headers: Dict[str, str] = {}
    print()
    info("Add custom headers (e.g. 'Authorization: Bearer x'). Blank line to finish.")
    info("Tip: a Cookie header sets cookies, e.g. 'Cookie: session=abc'.")
    while True:
        line = ask_raw("Header")
        if not line.strip():
            break
        parsed = parse_header_line(line)
        if not parsed:
            err("Use 'Name: value' format.")
            continue
        headers[parsed[0]] = parsed[1]
        ok(f"{parsed[0]} set.")
    return headers

def prompt_mutations() -> List[str]:
    """Let the user pick which mutators to enable."""
    print()
    section("Mutations (optional — detection-only transforms)")
    for i, (key, desc) in enumerate(_MUTATION_KEYS, 1):
        print(f"  {color(f'[{i}]', C.GREEN)}  {color(key, C.WHITE):<14} {color(desc, C.DIM)}")
    print()
    sel = ask("Enable which? (comma numbers, 'all', Enter=none)").strip().lower()
    if not sel:
        return []
    if sel == "all":
        return [k for k, _ in _MUTATION_KEYS]
    enabled: List[str] = []
    for part in re.split(r"[,\s]+", sel):
        if part.isdigit() and 1 <= int(part) <= len(_MUTATION_KEYS):
            enabled.append(_MUTATION_KEYS[int(part) - 1][0])
    return dedupe_keep_order(enabled)

def choose_payloads(allow_file: bool = True,
                    default_keys: Optional[List[str]] = None) -> List[str]:
    """
    Interactive payload source selection: built-in list(s), external file,
    or manual entry; optionally expanded with mutations.
    """
    print()
    section("Payload source")
    keys = list(WORDLIST_REGISTRY.keys())
    for i, k in enumerate(keys, 1):
        name, lst = WORDLIST_REGISTRY[k]
        print(f"  {color(f'[{i}]', C.GREEN)}  {color(name, C.WHITE):<28} "
              f"{color(f'({len(lst)} entries)', C.DIM)}")
    nfile = len(keys) + 1
    nman = len(keys) + 2
    if allow_file:
        print(f"  {color(f'[{nfile}]', C.GREEN)}  {color('Load external wordlist file', C.WHITE)}")
    print(f"  {color(f'[{nman}]', C.GREEN)}  {color('Type payloads manually', C.WHITE)}")
    print()
    hint("You may combine built-in lists, e.g. '1,3,4'.")
    sel = ask("Choose source(s)", ",".join(str(keys.index(k) + 1) for k in (default_keys or ["paths"]) if k in keys) or "1")
    payloads: List[str] = []
    picks = [p for p in re.split(r"[,\s]+", sel.strip()) if p]
    for p in picks:
        if p.isdigit():
            n = int(p)
            if 1 <= n <= len(keys):
                payloads.extend(WORDLIST_REGISTRY[keys[n - 1]][1])
            elif allow_file and n == nfile:
                path = ask("Wordlist file path")
                try:
                    loaded = load_wordlist_file(path)
                    ok(f"Loaded {len(loaded)} entries from {path}")
                    payloads.extend(loaded)
                except (FileNotFoundError, OSError) as e:
                    err(str(e))
            elif n == nman:
                info("Type payloads, blank line to finish.")
                while True:
                    v = ask_raw("Payload")
                    if not v.strip():
                        break
                    payloads.append(v)
    payloads = dedupe_keep_order(payloads)
    if not payloads:
        warn("No payloads selected.")
        return []
    ok(f"{len(payloads)} base payload(s) selected.")
    # Optional mutations
    muts = prompt_mutations()
    if muts:
        before = len(payloads)
        payloads = apply_mutations(payloads, muts, cap=20000)
        ok(f"Mutations expanded {before} → {len(payloads)} payloads.")
    return payloads

def _parse_hide_codes(raw: str) -> set:
    out: set = set()
    for part in re.split(r"[,\s]+", (raw or "").strip()):
        if part.isdigit():
            out.add(int(part))
    return out

def live_runner(job: FuzzJob, baseline: Baseline,
                recurse: bool = False) -> List[Hit]:
    """Run a job with a live progress line and incremental hit notices."""
    total = len(job.payloads)
    section(f"Fuzzing — {total} requests, {job.threads} threads")
    state = {"last": 0.0}
    hit_counter = {"interesting": 0}

    def on_progress(done: int, tot: int) -> None:
        now = time.time()
        if now - state["last"] < 0.1 and done < tot:
            return
        state["last"] = now
        sys.stdout.write("\r" + progress_bar(done, tot,
                         label=f"{done}/{tot}  hits={hit_counter['interesting']}"))
        sys.stdout.flush()

    def on_hit(h: Hit) -> None:
        if h.interesting:
            hit_counter["interesting"] += 1

    hits = run_fuzz(job, baseline, on_hit=on_hit, on_progress=on_progress)
    sys.stdout.write("\r" + " " * (terminal_width() - 2) + "\r")
    sys.stdout.flush()
    ok(f"Completed {len(hits)} requests.")

    if recurse and job.recursion_depth > 0:
        roots = discover_directories(hits)
        if roots:
            info(f"Found {len(roots)} directory root(s) — recursing to depth {job.recursion_depth}.")
            rec_hits = recurse_fuzz(job, baseline, roots, job.payloads,
                                    job.recursion_depth, on_hit=on_hit,
                                    on_progress=on_progress)
            sys.stdout.write("\r" + " " * (terminal_width() - 2) + "\r")
            hits.extend(rec_hits)
            ok(f"Recursion added {len(rec_hits)} more requests.")
        else:
            info("No directory roots discovered to recurse into.")
    return hits

def finalize_run(job: FuzzJob, baseline: Baseline, hits: List[Hit]) -> None:
    """Render + export + clipboard flow shared by modules."""
    inter = sum(1 for h in hits if h.interesting)
    errs = sum(1 for h in hits if h.error)
    print()
    section(f"Results — {inter} interesting / {len(hits)} total  ({errs} errors)")
    render_hits_table(hits, only_interesting=True, limit=40)
    # Offer per-hit drill-down
    print()
    if inter and confirm("Inspect a hit in detail?", default=False):
        shown = sorted([h for h in hits if h.interesting], key=lambda h: h.score, reverse=True)[:40]
        idx = ask("Rank number (1=top)", "1")
        if idx.isdigit() and 1 <= int(idx) <= len(shown):
            print_hit_detail(shown[int(idx) - 1])
    offer_export(job, baseline, hits)
    offer_clipboard_urls(hits)
