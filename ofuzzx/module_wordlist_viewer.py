from __future__ import annotations

from .colour_design_system import C, color
from .save_clipboard import offer_save
from .ui_primitives import ask, confirm, err, print_header, section, table
from .wordlists import WORDLIST_REGISTRY

# ═══════════════════════════════════════════════════════════════
# MODULE — WORDLIST VIEWER
# ═══════════════════════════════════════════════════════════════


def module_wordlists() -> None:
    print_header("Built-in Wordlists")
    keys = list(WORDLIST_REGISTRY.keys())
    rows = []
    for k in keys:
        name, lst = WORDLIST_REGISTRY[k]
        rows.append([k, name, str(len(lst))])
    table(["Key", "Name", "Entries"], rows)
    print()
    sel = ask("View which list? (key, Enter to skip)").strip().lower()
    if not sel:
        return
    entry = WORDLIST_REGISTRY.get(sel)
    if not entry:
        err("Unknown list key."); return
    name, lst = entry
    section(f"{name} — {len(lst)} entries")
    for i in range(0, len(lst), 4):
        chunk = lst[i:i + 4]
        print("    " + "  ".join(color(f"{c:<20}", C.WHITE) for c in chunk))
    print()
    if confirm("Export this list to a file?", default=False):
        offer_save("\n".join(lst), f"ofuzxx-wordlist-{sel}.txt", ask_first=False)
