from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Tuple
import argparse
import re
import sys

from .identity_constants import __version__
from .baseline_scoring import Baseline, calibrate_baseline
from .colour_design_system import no_color, set_no_color
from .config import CONFIG, DEFAULT_MARKER
from .fuzz_runner import FuzzJob, run_fuzz
from .hit_model import Hit
from .interactive_helpers import _parse_hide_codes, parse_header_line
from .mutation_engine import _MUTATION_KEYS, apply_mutations
from .recursion import discover_directories, recurse_fuzz
from .report_export import report_to_csv, report_to_json, report_to_txt
from .self_test import run_self_test
from .url_template import DEFAULT_MARKER_TOKEN, build_query_variants, inject_marker
from .wordlist_loading import dedupe_keep_order, load_wordlist_file
from .wordlists import WORDLIST_REGISTRY

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OFuzzX -u https://site/FUZZ -w paths
  OFuzzX -u 'https://site/search?q=FUZZ' -w params --threads 20
  OFuzzX -u https://site/FUZZ -w /path/to/list.txt --json -o out.json
  OFuzzX -u https://site/FUZZ -H 'Authorization: Bearer x' -X GET
  OFuzzX -u 'https://site/a?x=1&y=2' -w xss        (auto-detect params)
  OFuzzX --list-wordlists
  OFuzzX --self-test
  OFuzzX --version

Authorized testing only — fuzz assets you own or are permitted to assess.
"""

def _resolve_cli_payloads(spec: str, mutations: List[str], limit: int) -> List[str]:
    """Turn a -w spec (built-in key, comma list, or file path) into payloads."""
    payloads: List[str] = []
    parts = [p for p in re.split(r"[,\s]+", spec.strip()) if p]
    for part in parts:
        if part.lower() in WORDLIST_REGISTRY:
            payloads.extend(WORDLIST_REGISTRY[part.lower()][1])
        else:
            # treat as file
            try:
                payloads.extend(load_wordlist_file(part, limit=limit))
            except (FileNotFoundError, OSError) as e:
                print(f"[ERROR] {e}", file=sys.stderr)
                sys.exit(2)
    payloads = dedupe_keep_order(payloads)
    if mutations:
        payloads = apply_mutations(payloads, mutations, cap=50000)
    if limit:
        payloads = payloads[:limit]
    return payloads

def _cli_output(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OFuzzX", epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"OFuzzX v{__version__} — HTTP parameter & path fuzzer (detection-only)")
    parser.add_argument("-u", "--url", help="target URL (use the marker, e.g. .../FUZZ)")
    parser.add_argument("-w", "--wordlist", default="paths",
                        help="built-in key(s) (paths,params,xss,ssti,traversal,backup,api) "
                             "or a file path; comma-separated")
    parser.add_argument("-H", "--header", action="append", default=[],
                        metavar="H", help="custom header 'Name: value' (repeatable)")
    parser.add_argument("-X", "--method", default=None, help="HTTP method (default GET)")
    parser.add_argument("-d", "--data", default=None, help="request body (marker allowed)")
    parser.add_argument("--marker", default=None, help=f"marker token (default {DEFAULT_MARKER})")
    parser.add_argument("--where", choices=["path", "query", "header", "body"],
                        default=None, help="which surface the marker targets")
    parser.add_argument("--header-fuzz", metavar="TMPL",
                        help="header template to fuzz, e.g. 'X-Forwarded-For: FUZZ'")
    parser.add_argument("--threads", type=int, default=None, help="worker threads")
    parser.add_argument("--rate", type=float, default=None, help="requests/second (0=unlimited)")
    parser.add_argument("--timeout", type=float, default=None, help="per-request timeout seconds")
    parser.add_argument("-k", "--insecure", action="store_true", help="do not verify TLS")
    parser.add_argument("-L", "--follow", action="store_true", help="follow redirects")
    parser.add_argument("--mutate", default="", help="comma list of mutators to apply "
                        "(case,urlencode,double,unicode,nullbyte,suffixslash,wrap or 'all')")
    parser.add_argument("--min-score", type=int, default=15, help="minimum interesting score")
    parser.add_argument("--hide", default=None, help="comma status codes to hide (default 404)")
    parser.add_argument("--limit", type=int, default=0, help="cap payload count (0=all)")
    parser.add_argument("--depth", type=int, default=0, help="light recursion depth (0=off)")
    parser.add_argument("--all", action="store_true", help="show all results, not only interesting")
    parser.add_argument("--format", choices=["txt", "csv", "json"], default="txt",
                        help="report format for -o / stdout")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("-o", "--output", help="write report to a file")
    parser.add_argument("-q", "--quiet", action="store_true", help="suppress progress on stderr")
    parser.add_argument("--list-wordlists", action="store_true", help="list built-in wordlists and exit")
    parser.add_argument("--self-test", action="store_true", help="run offline self-test and exit")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version", version=f"OFuzzX {__version__}")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)

    if args.self_test:
        return 0 if run_self_test(verbose=True) else 1

    if args.list_wordlists:
        for k in WORDLIST_REGISTRY:
            name, lst = WORDLIST_REGISTRY[k]
            print(f"{k:<12} {len(lst):>5}  {name}")
        return 0

    # Apply global overrides to CONFIG for this run.
    if args.insecure:
        CONFIG["verify_tls"] = False
    if args.follow:
        CONFIG["follow_redirects"] = True
    if args.timeout is not None:
        CONFIG["timeout"] = float(args.timeout)
    if args.threads is not None:
        CONFIG["threads"] = max(1, int(args.threads))
    if args.rate is not None:
        CONFIG["rate_limit"] = max(0.0, float(args.rate))

    if not args.url:
        parser.print_help()
        return 0

    marker = args.marker or CONFIG["marker"]
    mutations = ([k for k, _ in _MUTATION_KEYS] if args.mutate.strip().lower() == "all"
                 else [m.strip() for m in args.mutate.split(",") if m.strip()])

    job = FuzzJob()
    job.marker = marker
    job.method = (args.method or CONFIG["method"]).upper()
    job.threads = CONFIG["threads"]
    job.rate = CONFIG["rate_limit"]
    job.timeout = CONFIG["timeout"]
    job.follow = CONFIG["follow_redirects"]
    job.verify = CONFIG["verify_tls"]
    job.min_score = args.min_score
    job.hide_codes = _parse_hide_codes(args.hide if args.hide is not None else str(CONFIG.get("hide_codes", "404")))
    job.recursion_depth = max(0, min(5, args.depth))

    # headers
    for h in args.header:
        parsed = parse_header_line(h)
        if parsed:
            job.headers[parsed[0]] = parsed[1]
        else:
            print(f"[ERROR] bad header '{h}' (use 'Name: value')", file=sys.stderr)
            return 2

    # Determine surface & templates
    templates: List[Tuple[str, str]] = []
    if args.header_fuzz:
        if marker not in args.header_fuzz:
            print("[ERROR] --header-fuzz template must contain the marker", file=sys.stderr)
            return 2
        job.where = "header"
        job.header_template = args.header_fuzz
        templates.append(("header", args.url))
    elif args.data:
        job.where = "body"
        job.body_template = args.data
        if marker not in args.data:
            print("[ERROR] --data body must contain the marker", file=sys.stderr)
            return 2
        templates.append(("body", args.url))
    elif args.where == "query" or (marker not in args.url):
        # auto-detect query params if no marker present
        if marker in args.url:
            job.where = "query"
            templates.append(("query", args.url))
        else:
            variants = build_query_variants(args.url)
            variants = [(n, t.replace(DEFAULT_MARKER_TOKEN, marker)) for n, t in variants]
            if not variants:
                print("[ERROR] no marker in URL and no query params to auto-detect",
                      file=sys.stderr)
                return 2
            job.where = "query"
            templates = variants
    else:
        job.where = args.where or "path"
        templates.append((job.where, args.url))

    job.payloads = _resolve_cli_payloads(args.wordlist, mutations, args.limit)
    if not job.payloads:
        print("[ERROR] no payloads resolved from -w", file=sys.stderr)
        return 2

    if not args.quiet:
        print(f"[*] OFuzzX v{__version__} — {len(job.payloads)} payloads × "
              f"{len(templates)} template(s), {job.threads} threads",
              file=sys.stderr)
        print("[*] Authorized testing only.", file=sys.stderr)

    all_hits: List[Hit] = []
    last_baseline = Baseline()
    for label, tpl in templates:
        job.template = tpl
        control = inject_marker(tpl, marker, "") if marker in tpl else tpl
        if job.where == "header":
            name, _, val = job.header_template.partition(":")
            ch = dict(job.headers); ch[name.strip()] = inject_marker(val.strip(), marker, "")
            last_baseline = calibrate_baseline(args.url, job.method, ch, None)
        elif job.where == "body":
            cb = inject_marker(job.body_template, marker, "").encode()
            last_baseline = calibrate_baseline(args.url, job.method, job.headers or None, cb)
        else:
            last_baseline = calibrate_baseline(control, job.method, job.headers or None, None)

        def on_progress(done: int, tot: int) -> None:
            if args.quiet:
                return
            sys.stderr.write(f"\r[*] {label}: {done}/{tot}")
            sys.stderr.flush()

        hits = run_fuzz(job, last_baseline, on_progress=on_progress)
        if not args.quiet:
            sys.stderr.write("\r" + " " * 40 + "\r")
        for h in hits:
            h.where = label
        all_hits.extend(hits)

    if job.recursion_depth > 0:
        roots = discover_directories(all_hits)
        if roots:
            rec = recurse_fuzz(job, last_baseline, roots, job.payloads, job.recursion_depth)
            all_hits.extend(rec)

    only = not args.all
    fmt = "json" if args.json else args.format
    if fmt == "csv":
        text = report_to_csv(job, last_baseline, all_hits, only)
    elif fmt == "json":
        text = report_to_json(job, last_baseline, all_hits, only)
    else:
        text = report_to_txt(job, last_baseline, all_hits, only)

    rc = _cli_output(text, args.output)
    inter = sum(1 for h in all_hits if h.interesting)
    if not args.quiet:
        print(f"[+] {inter} interesting / {len(all_hits)} total", file=sys.stderr)
    return rc
