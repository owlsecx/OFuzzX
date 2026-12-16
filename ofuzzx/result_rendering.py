from __future__ import annotations

from typing import List

from .colour_design_system import C, color
from .hit_model import Hit
from .ui_primitives import hint, info, section, table

# ═══════════════════════════════════════════════════════════════
# RESULT RENDERING
# ═══════════════════════════════════════════════════════════════


def _status_color(status: int) -> str:
    if status == 0:
        return C.DIM
    if 200 <= status < 300:
        return C.GREEN
    if 300 <= status < 400:
        return C.CYAN
    if status in (401, 403):
        return C.ORANGE
    if 400 <= status < 500:
        return C.YELLOW
    if status >= 500:
        return C.RED + C.BOLD
    return C.WHITE

def _score_color(score: int) -> str:
    if score >= 45:
        return C.RED + C.BOLD
    if score >= 25:
        return C.ORANGE
    if score >= 15:
        return C.YELLOW
    return C.DIM

def hit_row(hit: Hit) -> List[str]:
    flags = []
    if hit.reflect_raw:
        flags.append(color("R", C.MAGENTA + C.BOLD))
    elif hit.reflected:
        flags.append(color("r", C.MAGENTA))
    if hit.ssti:
        flags.append(color("T", C.RED + C.BOLD))
    if hit.signatures:
        flags.append(color("E", C.RED))
    if hit.redirected or hit.status in (301, 302, 303, 307, 308):
        flags.append(color("→", C.CYAN))
    flagstr = "".join(flags) if flags else color("·", C.DIM)
    status_s = (color(str(hit.status or "ERR"), _status_color(hit.status))
                if not hit.error else color("ERR", C.DIM))
    return [
        color(str(hit.score), _score_color(hit.score)),
        status_s,
        f"{hit.length:,}",
        str(hit.words),
        flagstr,
        (hit.payload[:34] + "…") if len(hit.payload) > 35 else hit.payload,
        (hit.title[:34] if hit.title else (hit.error[:34] if hit.error else "")),
    ]

def render_hits_table(hits: List[Hit], only_interesting: bool = True,
                      limit: int = 0) -> None:
    shown = [h for h in hits if (h.interesting or not only_interesting)]
    shown.sort(key=lambda h: h.score, reverse=True)
    if limit:
        shown = shown[:limit]
    if not shown:
        info("No interesting hits to display.")
        return
    headers = ["Score", "Code", "Length", "Words", "Flags", "Payload", "Title / Note"]
    rows = [hit_row(h) for h in shown]
    table(headers, rows)
    print()
    hint("Flags: R=raw-reflect  r=encoded-reflect  T=SSTI  E=error-sig  →=redirect")

def print_hit_detail(hit: Hit) -> None:
    section(f"Hit — {hit.payload[:50]}")
    print(f"    {color('URL     :', C.CYAN)} {color(hit.url, C.WHITE)}")
    print(f"    {color('Status  :', C.CYAN)} {color(str(hit.status), _status_color(hit.status))}  {hit.content_type}")
    print(f"    {color('Length  :', C.CYAN)} {hit.length:,}   "
          f"{color('Words:', C.CYAN)} {hit.words}   {color('Lines:', C.CYAN)} {hit.lines}")
    print(f"    {color('Elapsed :', C.CYAN)} {hit.elapsed}s   "
          f"{color('Score:', C.CYAN)} {color(str(hit.score), _score_color(hit.score))}")
    if hit.title:
        print(f"    {color('Title   :', C.CYAN)} {hit.title}")
    if hit.location:
        print(f"    {color('Location:', C.CYAN)} {hit.location}")
    if hit.ssti:
        print(f"    {color('SSTI    :', C.RED + C.BOLD)} canary evaluated → {hit.ssti}")
    if hit.reflected:
        kind = "un-encoded" if hit.reflect_raw else "encoded"
        print(f"    {color('Reflect :', C.MAGENTA)} payload reflected ({kind})")
    if hit.signatures:
        print(f"    {color('Signals :', C.RED)}")
        for s in hit.signatures:
            print(f"      • [{color(s['category'], C.ORANGE)}] {color(s['excerpt'], C.DIM)}")
    if hit.reasons:
        print(f"    {color('Reasons :', C.CYAN)}")
        for r in hit.reasons:
            print(f"      - {color(r, C.DIM)}")
