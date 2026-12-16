from __future__ import annotations

from typing import List, Tuple
import urllib.parse

# ═══════════════════════════════════════════════════════════════
# URL / TEMPLATE HANDLING
# ═══════════════════════════════════════════════════════════════


class FetchError(Exception):
    """Raised for clean, user-facing network failures."""

def normalize_url(raw: str) -> str:
    """Turn user input into an absolute http(s) URL or raise ValueError.
    The FUZZ marker (if present) is preserved verbatim."""
    u = (raw or "").strip().strip("'\"")
    if not u:
        raise ValueError("empty URL")
    if "://" not in u:
        u = "http://" + u if u.startswith("localhost") or u.startswith("127.") else "https://" + u
    parts = urllib.parse.urlsplit(u)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported scheme '{scheme}' (only http/https)")
    if not parts.hostname:
        raise ValueError("URL has no host")
    if parts.port is not None and not (0 < parts.port < 65536):
        raise ValueError("invalid port")
    path = parts.path or "/"
    return urllib.parse.urlunsplit((scheme, parts.netloc, path, parts.query, parts.fragment))

def host_of(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""

def base_dir_of(url: str) -> str:
    """Return the directory portion of a URL (for recursion)."""
    parts = urllib.parse.urlsplit(url)
    path = parts.path or "/"
    if not path.endswith("/"):
        path = path.rsplit("/", 1)[0] + "/"
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, "", ""))

def count_markers(template: str, marker: str) -> int:
    return template.count(marker) if marker else 0

def inject_marker(template: str, marker: str, payload: str) -> str:
    """Replace every marker occurrence in a template string with payload."""
    if not marker:
        return template
    return template.replace(marker, payload)

def build_query_variants(url: str) -> List[Tuple[str, str]]:
    """
    For a URL with existing query parameters, return one template per
    parameter where that parameter's value is replaced by the marker.
    Returns list of (param_name, templated_url).
    """
    parts = urllib.parse.urlsplit(url)
    pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    variants: List[Tuple[str, str]] = []
    for idx, (name, _val) in enumerate(pairs):
        new_pairs = list(pairs)
        new_pairs[idx] = (name, DEFAULT_MARKER_TOKEN)
        new_q = urllib.parse.urlencode(new_pairs, safe=DEFAULT_MARKER_TOKEN)
        # urlencode will percent-encode the marker token chars; restore it
        new_q = new_q.replace(urllib.parse.quote(DEFAULT_MARKER_TOKEN), DEFAULT_MARKER_TOKEN)
        templated = urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path, new_q, ""))
        variants.append((name, templated))
    return variants

# Internal token used when auto-templating query params. It is unlikely
# to collide with real values and is swapped to the configured marker.
DEFAULT_MARKER_TOKEN = "__OFZX_MARK__"
