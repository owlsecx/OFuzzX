from __future__ import annotations

from .identity_constants import __author__, __edition__, __version__, __website__
from .colour_design_system import C, color
from .config import _CONFIG_FILE
from .ui_primitives import info, print_header, section, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# MODULE — ABOUT
# ═══════════════════════════════════════════════════════════════


def module_about() -> None:
    print_header("About OFuzzX")
    print()
    info(f"Version : {__version__} — {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("What OFuzzX is")
    wrap_print("OFuzzX is an HTTP parameter & path fuzzer. It mutates paths, "
               "query parameters, headers and bodies around a FUZZ marker, then "
               "scores every response against a calibrated baseline so only real "
               "anomalies surface — status changes, size deltas, reflections, "
               "error signatures and SSTI canary evaluations.")
    print()
    section("What OFuzzX is NOT")
    wrap_print("It is not a directory brute-forcer (use ODirHunt) and not a SQL "
               "injection engine (use OSQL). OFuzzX never sends code-executing "
               "payloads: its XSS/SSTI entries are inert canaries used purely to "
               "detect reflection or template evaluation for a human to review.")
    print()
    section("Scoring model")
    print(f"    {color('Status change vs baseline', C.CYAN)}   +30")
    print(f"    {color('Size delta ≥ threshold', C.CYAN)}      +up to 25")
    print(f"    {color('401/403 boundary', C.CYAN)}            +18")
    print(f"    {color('500-class server error', C.CYAN)}      +22")
    print(f"    {color('Raw payload reflection', C.CYAN)}      +25")
    print(f"    {color('SSTI canary evaluated', C.CYAN)}       +45")
    print(f"    {color('Error signature(s)', C.CYAN)}          +20 and up")
    print(f"    {color('Soft-404 match', C.CYAN)}              −20 (suppressed)")
    print()
    warn("AUTHORIZED TESTING ONLY. Fuzz only systems you own or have explicit, "
         "written permission to assess. Misuse may be illegal and unethical. "
         "OFuzzX is detection-only by design and performs no exploitation.")
