from __future__ import annotations

from pathlib import Path
from typing import Iterable, List

# ═══════════════════════════════════════════════════════════════
# WORDLIST FILE LOADING
# ═══════════════════════════════════════════════════════════════


def load_wordlist_file(path: str, limit: int = 0) -> List[str]:
    """
    Load a wordlist from a file (one entry per line). Blank lines and
    lines beginning with '#' are ignored. Never raises for content; a
    missing/unreadable file raises FileNotFoundError / OSError which the
    caller handles cleanly.
    """
    p = Path(str(path).strip().strip("'\"")).expanduser()
    if not p.exists():
        raise FileNotFoundError(f"wordlist not found: {p}")
    if not p.is_file():
        raise FileNotFoundError(f"not a file: {p}")
    out: List[str] = []
    seen: set = set()
    with open(p, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\r\n")
            if not line or line.lstrip().startswith("#"):
                continue
            if line in seen:
                continue
            seen.add(line)
            out.append(line)
            if limit and len(out) >= limit:
                break
    return out

def dedupe_keep_order(items: Iterable[str]) -> List[str]:
    seen: set = set()
    out: List[str] = []
    for it in items:
        if it not in seen:
            seen.add(it)
            out.append(it)
    return out
