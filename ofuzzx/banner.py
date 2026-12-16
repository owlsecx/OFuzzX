from __future__ import annotations

from .identity_constants import __author__, __edition__, __version__, __website__
from .colour_design_system import C, color, terminal_width

# ═══════════════════════════════════════════════════════════════
# BANNER
# ═══════════════════════════════════════════════════════════════


_BANNER_ART = r"""
 ██████╗ ███████╗██╗   ██╗███████╗███████╗██╗  ██╗
██╔═══██╗██╔════╝██║   ██║╚══███╔╝╚══███╔╝╚██╗██╔╝
██║   ██║█████╗  ██║   ██║  ███╔╝   ███╔╝  ╚███╔╝
██║   ██║██╔══╝  ██║   ██║ ███╔╝   ███╔╝   ██╔██╗
╚██████╔╝██║     ╚██████╔╝███████╗███████╗██╔╝ ██╗
 ╚═════╝ ╚═╝      ╚═════╝ ╚══════╝╚══════╝╚═╝  ╚═╝"""

def banner() -> None:
    w = terminal_width()
    print(color(_BANNER_ART, C.CYAN))
    print(color(f"  HTTP Parameter & Path Fuzzer  v{__version__}  — {__edition__}",
                C.MAGENTA + C.BOLD))
    print(color("  Template │ Marker │ Mutate │ Score │ Anomaly │ Recurse │ Report",
                C.WHITE))
    print()
    print(
        color("  Author  : ", C.DIM) + color(__author__, C.CYAN) +
        color("   │   Website : ", C.DIM) + color(__website__, C.CYAN)
    )
    print(color("─" * min(w, 70), C.CYAN))
    print(color("  ⚠  Authorized testing only — fuzz assets you own or may assess.",
                C.ORANGE))
    print(color("─" * min(w, 70), C.CYAN))
    print()
