from __future__ import annotations

from typing import Dict, List, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# ERROR SIGNATURE HEURISTICS  (read-only detection)
# ═══════════════════════════════════════════════════════════════


#
# Signatures of information-disclosure in a response body. OFuzzX only
# *reports* a match — it never attempts to exploit the condition.

_ERROR_SIGNATURES: List[Tuple[str, str]] = [
    # SQL errors
    ("sql",   r"you have an error in your sql syntax"),
    ("sql",   r"warning:\s+mysql_"),
    ("sql",   r"mysqli?_fetch"),
    ("sql",   r"unclosed quotation mark after the character string"),
    ("sql",   r"microsoft ole db provider for sql server"),
    ("sql",   r"odbc sql server driver"),
    ("sql",   r"pg_query\(\)|pg_exec\(\)"),
    ("sql",   r"postgresql.*error|org\.postgresql\.util\.psqlexception"),
    ("sql",   r"sqlite3?::|sqlite_error|sqlite3\.operationalerror"),
    ("sql",   r"ora-\d{5}"),
    ("sql",   r"quoted string not properly terminated"),
    ("sql",   r"sqlstate\[\w+\]"),
    # Stack traces / framework errors
    ("stack", r"traceback \(most recent call last\)"),
    ("stack", r"\bat [\w.$]+\([\w.]+\.java:\d+\)"),
    ("stack", r"exception in thread"),
    ("stack", r"system\.(null|argument|invalidoperation)exception"),
    ("stack", r"fatal error: uncaught"),
    ("stack", r"\bstack trace:"),
    ("stack", r"org\.springframework\."),
    ("stack", r"werkzeug\.exceptions|django\.core\.exceptions"),
    ("stack", r"rails\.application|actioncontroller::"),
    ("stack", r"nodejs.*\bat .*\.js:\d+:\d+"),
    ("stack", r"goroutine \d+ \[running\]"),
    # PHP warnings / notices
    ("php",   r"<b>warning</b>:|<b>fatal error</b>:|<b>notice</b>:"),
    ("php",   r"call stack|php warning|php notice|php fatal"),
    ("php",   r"undefined (index|variable|offset)"),
    # Path disclosure
    ("path",  r"[a-z]:\\(?:[\w.$-]+\\)+[\w.$-]+"),
    ("path",  r"/(?:var|etc|usr|home|opt|srv|www)/[\w./-]{4,}"),
    ("path",  r"document_root|server_name|path_translated"),
    # Debug / config disclosure
    ("debug", r"debug\s*=\s*true|app_debug|display_errors"),
    ("debug", r"whoops\\|laravel.*debug|symfony.*profiler"),
    ("debug", r"x-debug-token|x-powered-by:\s*php"),
    # Config / secrets echoes
    ("secret", r"-----begin (rsa |ec |openssh )?private key-----"),
    ("secret", r"aws_secret_access_key|aws_access_key_id"),
    ("secret", r"api[_-]?key\s*[:=]\s*['\"][\w-]{16,}"),
]

_COMPILED_SIGS: List[Tuple[str, "re.Pattern[str]"]] = [
    (cat, re.compile(pat, re.I)) for cat, pat in _ERROR_SIGNATURES
]

def scan_error_signatures(body: str) -> List[Dict[str, str]]:
    """Return a list of matched signatures: {category, pattern, excerpt}."""
    if not body:
        return []
    found: List[Dict[str, str]] = []
    seen: set = set()
    for cat, rx in _COMPILED_SIGS:
        m = rx.search(body)
        if m:
            key = (cat, rx.pattern)
            if key in seen:
                continue
            seen.add(key)
            start = max(0, m.start() - 20)
            end = min(len(body), m.end() + 40)
            excerpt = re.sub(r"\s+", " ", body[start:end]).strip()
            found.append({"category": cat, "pattern": rx.pattern, "excerpt": excerpt[:160]})
    return found
