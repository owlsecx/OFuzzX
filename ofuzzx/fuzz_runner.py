from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Tuple
import concurrent.futures as cf
import threading
import time
import urllib.parse

from .baseline_scoring import Baseline, extract_keywords
from .config import CONFIG
from .hit_model import Hit, decide_interesting, score_response
from .http_fetch import _describe_exc, fetch
from .rate_limiter import RateLimiter
from .ui_primitives import warn
from .url_template import inject_marker

# ═══════════════════════════════════════════════════════════════
# FUZZ JOB & THREADED RUNNER
# ═══════════════════════════════════════════════════════════════


class FuzzJob:
    """Everything a run needs: template, payloads and knobs."""

    def __init__(self) -> None:
        self.template: str = ""          # URL with marker
        self.marker: str = CONFIG["marker"]
        self.method: str = CONFIG["method"]
        self.headers: Dict[str, str] = {}
        self.header_template: str = ""    # a header value may carry the marker
        self.body_template: str = ""      # body may carry the marker
        self.payloads: List[str] = []
        self.where: str = "path"          # path | query | header | body
        self.follow: bool = CONFIG["follow_redirects"]
        self.verify: bool = CONFIG["verify_tls"]
        self.timeout: float = CONFIG["timeout"]
        self.threads: int = CONFIG["threads"]
        self.rate: float = CONFIG["rate_limit"]
        self.retries: int = CONFIG["retries"]
        self.min_score: int = 15
        self.hide_codes: set = set()
        self.recursion_depth: int = CONFIG["recursion_depth"]
        self.extra_param_name: str = ""   # when where == "query" fuzzing one param

    def summary(self) -> List[Tuple[str, str]]:
        return [
            ("Template", self.template[:70]),
            ("Marker", self.marker),
            ("Where", self.where),
            ("Method", self.method),
            ("Payloads", str(len(self.payloads))),
            ("Threads", str(self.threads)),
            ("Rate/s", str(self.rate) if self.rate else "unlimited"),
            ("Timeout", f"{self.timeout}s"),
            ("Follow redirects", "yes" if self.follow else "no"),
            ("Verify TLS", "yes" if self.verify else "no"),
            ("Recursion depth", str(self.recursion_depth)),
        ]

def build_request_for(job: FuzzJob, payload: str) -> Tuple[str, Dict[str, str], Optional[bytes]]:
    """
    Produce (url, headers, body) for one payload by injecting the marker
    into whichever surface the job targets.
    """
    url = job.template
    headers = dict(job.headers)
    body_bytes: Optional[bytes] = None

    if job.where in ("path", "query"):
        url = inject_marker(job.template, job.marker, urllib.parse.quote(payload, safe="")
                            if job.where == "query" else payload)
    if job.where == "header" and job.header_template:
        # header_template looks like "Name: value-with-FUZZ"
        name, _, val = job.header_template.partition(":")
        headers[name.strip()] = inject_marker(val.strip(), job.marker, payload)
    if job.where == "body" and job.body_template:
        body_str = inject_marker(job.body_template, job.marker, payload)
        body_bytes = body_str.encode("utf-8", "replace")
    elif job.body_template:
        body_bytes = job.body_template.encode("utf-8", "replace")

    return url, headers, body_bytes

def _fetch_with_retries(url: str, method: str, headers: Dict[str, str],
                        body: Optional[bytes], follow: bool, verify: bool,
                        timeout: float, retries: int) -> Dict[str, Any]:
    last: Dict[str, Any] = {}
    for attempt in range(max(1, retries + 1)):
        resp = fetch(url, method=method, extra_headers=headers, body=body,
                     follow=follow, verify=verify, timeout=timeout)
        if not resp.get("error"):
            return resp
        last = resp
        # Only retry transient-looking errors.
        e = resp.get("error", "")
        if not any(k in e for k in ("timed out", "reset", "refused", "network")):
            return resp
        time.sleep(0.15 * (attempt + 1))
    return last

def run_fuzz(job: FuzzJob, baseline: Baseline,
             on_hit: Optional[Callable[[Hit], None]] = None,
             on_progress: Optional[Callable[[int, int], None]] = None,
             stop_flag: Optional[Callable[[], bool]] = None) -> List[Hit]:
    """
    Execute a fuzz job with a thread pool. Returns all scored Hits
    (interesting or not). on_hit is called for each completed request;
    on_progress(done, total) for the live bar. Never raises per request.
    """
    limiter = RateLimiter(job.rate)
    total = len(job.payloads)
    hits: List[Hit] = []
    done = 0
    lock = threading.Lock()
    base_kw = extract_keywords(baseline.body_sample) if baseline.body_sample else set()

    def worker(payload: str) -> Hit:
        if stop_flag and stop_flag():
            h = Hit(); h.payload = payload; h.error = "stopped"; return h
        limiter.wait()
        url, headers, body = build_request_for(job, payload)
        resp = _fetch_with_retries(url, job.method, headers, body, job.follow,
                                   job.verify, job.timeout, job.retries)
        hit = score_response(payload, resp, baseline, where=job.where,
                             baseline_keywords=base_kw)
        hit.interesting = decide_interesting(hit, baseline, job.min_score, job.hide_codes)
        return hit

    workers = max(1, min(job.threads, total or 1))
    try:
        with cf.ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {ex.submit(worker, p): p for p in job.payloads}
            for fut in cf.as_completed(futs):
                try:
                    hit = fut.result()
                except Exception as e:  # noqa: BLE001
                    hit = Hit()
                    hit.payload = futs[fut]
                    hit.error = _describe_exc(e)
                with lock:
                    hits.append(hit)
                    done += 1
                if on_hit:
                    try:
                        on_hit(hit)
                    except Exception:
                        pass
                if on_progress:
                    try:
                        on_progress(done, total)
                    except Exception:
                        pass
                if stop_flag and stop_flag():
                    break
    except KeyboardInterrupt:
        warn("Run interrupted — returning partial results.")
    return hits
