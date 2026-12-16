from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import json

from .identity_constants import __version__, __website__
from .ui_primitives import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION  (persisted to ~/OFuzzX/config.json)
# ═══════════════════════════════════════════════════════════════


_APP_DIR     = Path.home() / "OFuzzX"
_CONFIG_FILE = _APP_DIR / "config.json"
_SESSION_DIR = _APP_DIR / "sessions"

_DEFAULT_UA = (f"Mozilla/5.0 (X11; Linux x86_64) OFuzzX/{__version__} "
               f"(+https://{__website__})")

DEFAULT_MARKER = "FUZZ"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "timeout":          10.0,
    "user_agent":       _DEFAULT_UA,
    "verify_tls":       True,
    "follow_redirects": False,
    "max_redirects":    5,
    "threads":          10,
    "rate_limit":       0.0,     # requests/second, 0 = unlimited
    "marker":           DEFAULT_MARKER,
    "method":           "GET",
    "body_limit":       65536,
    "retries":          1,
    "recursion_depth":  0,
    "size_delta_pct":   25.0,    # % size change vs baseline => interesting
    "save_dir":         str(_APP_DIR),
    "clipboard":        True,
    "utc_timestamps":   False,
    "random_agent":     False,
    "hide_codes":       "404",   # comma list of status codes to hide
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k not in cfg:
                        continue
                    if isinstance(cfg[k], bool):
                        if isinstance(v, bool):
                            cfg[k] = v
                    elif isinstance(cfg[k], float):
                        if isinstance(v, (int, float)):
                            cfg[k] = float(v)
                    elif isinstance(cfg[k], int):
                        if isinstance(v, int):
                            cfg[k] = v
                    elif isinstance(cfg[k], str):
                        if isinstance(v, str):
                            cfg[k] = v
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()

# A small pool of plausible desktop user-agents for --random-agent.
_UA_POOL: List[str] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
    _DEFAULT_UA,
]
