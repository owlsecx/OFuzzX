from __future__ import annotations

from .colour_design_system import C, color
from .config import _CONFIG_FILE
from .mutation_engine import _MUTATION_KEYS
from .ui_primitives import print_header, section, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# MODULE — HELP
# ═══════════════════════════════════════════════════════════════


def show_help() -> None:
    print_header("OFuzzX — Usage Guide")
    section("Concept")
    wrap_print("Pick a surface to fuzz (path / query / header / body), mark the "
               "injection point with a FUZZ marker, choose payloads, and OFuzzX "
               "sends one request per payload through a threaded engine, scoring "
               "each response against a baseline control request.")
    section("Markers")
    wrap_print("The marker (default 'FUZZ') is a literal placeholder in your "
               "template. Example path:  https://site/api/FUZZ/users")
    wrap_print("Example query value:  https://site/search?q=FUZZ")
    wrap_print("For query mode you can also omit the marker — OFuzzX auto-detects "
               "existing parameters and offers to fuzz each one.")
    section("Payloads")
    wrap_print("Choose one or more built-in lists (paths, params, xss, ssti, "
               "traversal, backup, api), load an external wordlist file, or type "
               "payloads by hand. Optionally expand them with mutations.")
    section("Mutations (detection-only)")
    for key, desc in _MUTATION_KEYS:
        print(f"    {color(key, C.GREEN):<22} {color(desc, C.DIM)}")
    section("Interesting-hit filter")
    wrap_print("A hit is shown when it beats the minimum score, reflects a payload "
               "un-encoded, evaluates an SSTI canary or trips an error signature — "
               "and is not a soft-404 look-alike.")
    section("CLI")
    print(color("""    OFuzxX -u https://site/FUZZ -w paths
    OFuzzX -u 'https://site/search?q=FUZZ' -w params --threads 20
    OFuzzX -u https://site/FUZZ -w /path/list.txt -X GET --json
    OFuzzX -u https://site/FUZZ -H 'Authorization: Bearer x' --marker FUZZ
    OFuzzX --list-wordlists
    OFuzzX --self-test
    OFuzzX --version""", C.DIM))
    section("Output")
    wrap_print("Export reports as TXT / CSV / JSON and copy hit URLs to the "
               "clipboard. Default save directory and all knobs live in "
               f"{_CONFIG_FILE}.")
    print()
    warn("Authorized testing only — fuzz assets you own or are permitted to assess.")
