from __future__ import annotations

from pathlib import Path
from typing import List
import re
import subprocess
import sys

from .baseline_scoring import Baseline
from .colour_design_system import C, color
from .config import CONFIG, _APP_DIR
from .fuzz_runner import FuzzJob
from .hit_model import Hit
from .report_export import report_to_csv, report_to_json, report_to_txt
from .ui_primitives import confirm, err, info, ok, ts_compact, warn
from .url_template import host_of

# ═══════════════════════════════════════════════════════════════
# SAVE / CLIPBOARD
# ═══════════════════════════════════════════════════════════════


def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        if input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower() != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  " + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  " + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     " + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        " + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result); return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname = fname_r if fname_r else default_name
    target = base_dir / fname
    if target.exists():
        if input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower() != "y":
            info("Save cancelled."); return
    _write_file(target, result)

def offer_export(job: FuzzJob, baseline: Baseline, hits: List[Hit]) -> None:
    if not hits:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    only = confirm("Only interesting hits?", default=True)
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  CSV")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    host = host_of(job.template) or "target"
    base = f"ofuzzx-{_safe_name(host)}-{ts_compact()}"
    if fmt == "2":
        data, ext = report_to_csv(job, baseline, hits, only), ".csv"
    elif fmt == "3":
        data, ext = report_to_json(job, baseline, hits, only), ".json"
    else:
        data, ext = report_to_txt(job, baseline, hits, only), ".txt"
    offer_save(data, base + ext, ask_first=False)

def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s or "target")[:48].strip("_") or "target"

def offer_clipboard_urls(hits: List[Hit]) -> None:
    if not CONFIG.get("clipboard", True):
        return
    urls = [h.url for h in hits if h.interesting and not h.error]
    if not urls:
        return
    print()
    if input(color(f"  [»] Copy {len(urls)} hit URL(s) to clipboard? [y/N]: ",
                   C.YELLOW)).strip().lower() != "y":
        return
    _clipboard_copy("\n".join(urls))

def _clipboard_copy(text: str) -> None:
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(["xclip", "-selection", "clipboard"],
                               input=text.encode(), check=True, capture_output=True, timeout=5)
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(["xsel", "--clipboard", "--input"],
                                   input=text.encode(), check=True, capture_output=True, timeout=5)
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(["wl-copy"], input=text.encode(), check=True,
                                   capture_output=True, timeout=5)
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:  # noqa: BLE001
        err(f"Clipboard unavailable: {e}")
