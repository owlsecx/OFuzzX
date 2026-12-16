from __future__ import annotations

from typing import Callable, Dict
import sys
import time

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .module_about import module_about
from .module_body_fuzz import module_body_fuzz
from .module_header_fuzz import module_header_fuzz
from .module_help import show_help
from .module_mutation_preview import module_mutation_preview
from .module_param_fuzz import module_param_fuzz
from .module_path_fuzz import module_path_fuzz
from .module_quick_scan import module_quick_scan
from .module_settings import module_settings
from .module_single_request import module_single_request
from .module_wordlist_viewer import module_wordlists
from .self_test import run_self_test
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MAIN MENU
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Path Fuzzing",       "inject marker into the URL path"),
    ("2",  C.GREEN,   "Parameter Fuzzing",  "marker in a query value / auto-detect"),
    ("3",  C.CYAN,    "Header Fuzzing",     "fuzz a header value (XFF, UA, ...)"),
    ("4",  C.CYAN,    "Body Fuzzing",       "fuzz a POST/PUT request body"),
    ("5",  C.MAGENTA, "Quick Scan",         "interesting-paths sweep vs baseline"),
    ("6",  C.MAGENTA, "Single Request",     "one probe, full scored breakdown"),
    ("7",  C.BLUE,    "Mutation Preview",   "see how a payload is transformed"),
    ("8",  C.BLUE,    "Wordlists",          "view / export built-in lists"),
    ("T",  C.YELLOW,  "Self-Test",          "offline sanity checks (no network)"),
    ("S",  C.YELLOW,  "Settings",           "threads, timeout, TLS verify ..."),
    ("A",  C.YELLOW,  "About",              "version, scoring model, scope"),
    ("?",  C.BLUE,    "Help",               "usage guide"),
    ("X",  C.RED,     "Exit",               ""),
]

_DISPATCH: Dict[str, Callable[[], None]] = {
    "1": module_path_fuzz,
    "2": module_param_fuzz,
    "3": module_header_fuzz,
    "4": module_body_fuzz,
    "5": module_quick_scan,
    "6": module_single_request,
    "7": module_mutation_preview,
    "8": module_wordlists,
    "T": lambda: run_self_test(verbose=True),
    "S": module_settings,
    "A": module_about,
    "?": show_help,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('[' + key + ']', clr):<{14 if no_color() else 23}}"
                  f"{color(f'{label:<18}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(); return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
