from __future__ import annotations

from pathlib import Path
from typing import Any

from .colour_design_system import C, color
from .config import CONFIG, _DEFAULT_CONFIG, save_config
from .ui_primitives import ask, err, ok, print_header, warn

# ═══════════════════════════════════════════════════════════════
# MODULE — SETTINGS
# ═══════════════════════════════════════════════════════════════


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<17} {color(str(CONFIG[k])[:56], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        print()
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "verify_tls" and not CONFIG[k]:
                warn("TLS verification disabled — use only for lab/internal targets.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                    if k == "timeout" and not 1 <= nv <= 300:
                        raise ValueError("timeout must be 1–300s")
                    if k == "rate_limit" and nv < 0:
                        raise ValueError("rate must be ≥ 0")
                    if k == "size_delta_pct" and not 0 <= nv <= 1000:
                        raise ValueError("delta must be 0–1000")
                elif isinstance(cur, int):
                    nv = int(v)
                    if k == "threads" and not 1 <= nv <= 200:
                        raise ValueError("threads must be 1–200")
                    if k in ("recursion_depth",) and not 0 <= nv <= 5:
                        raise ValueError("depth must be 0–5")
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")
