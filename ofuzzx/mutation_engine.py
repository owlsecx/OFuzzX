from __future__ import annotations

from collections import OrderedDict
from typing import Callable, Dict, List, Sequence, Tuple
import urllib.parse

from .wordlist_loading import dedupe_keep_order

# ═══════════════════════════════════════════════════════════════
# MUTATION ENGINE  (detection-only transformations)
# ═══════════════════════════════════════════════════════════════


# Each mutator takes one payload string and returns a (possibly empty)
# list of mutated variants. Mutations are opt-in per run and purely
# change the *shape* of a token — never its executable semantics.

_MUTATION_KEYS: List[Tuple[str, str]] = [
    ("case",         "Case folds (upper / lower / title / swap)"),
    ("urlencode",    "URL-encode the payload once"),
    ("double",       "Double URL-encode the payload"),
    ("unicode",      "Unicode homoglyph / overlong-style tricks"),
    ("nullbyte",     "Append a null-byte suffix (%00)"),
    ("suffixslash",  "Append / and ;/ path confusables"),
    ("wrap",         "Wrap in common delimiters ' \" ` )"),
]

def _mut_case(payload: str) -> List[str]:
    variants = [
        payload.upper(),
        payload.lower(),
        payload.title(),
        payload.swapcase(),
    ]
    return [v for v in variants if v and v != payload]

def _mut_urlencode(payload: str) -> List[str]:
    once = urllib.parse.quote(payload, safe="")
    return [once] if once != payload else []

def _mut_double(payload: str) -> List[str]:
    once = urllib.parse.quote(payload, safe="")
    twice = urllib.parse.quote(once, safe="")
    out = []
    if twice not in (payload, once):
        out.append(twice)
    return out

# A handful of ASCII → confusable homoglyph substitutions used to
# probe naive input filters. Detection only; nothing executes.
_HOMOGLYPHS: Dict[str, str] = {
    "a": "а",  # Cyrillic a
    "e": "е",  # Cyrillic e
    "o": "о",  # Cyrillic o
    "p": "р",  # Cyrillic er
    "c": "с",  # Cyrillic es
    "i": "і",  # Cyrillic byelorussian-ukrainian i
    "x": "х",  # Cyrillic ha
    "s": "ѕ",  # Cyrillic dze
}

def _mut_unicode(payload: str) -> List[str]:
    out: List[str] = []
    # Homoglyph swap of the first substitutable character.
    for i, ch in enumerate(payload):
        low = ch.lower()
        if low in _HOMOGLYPHS:
            swapped = payload[:i] + _HOMOGLYPHS[low] + payload[i + 1:]
            if swapped != payload:
                out.append(swapped)
            break
    # Fullwidth variant (adds width, same meaning to a human).
    fw = "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in payload)
    if fw != payload:
        out.append(fw)
    # NFKC-normalising probe: prepend a zero-width space.
    out.append("\u200b" + payload)
    return dedupe_keep_order(out)

def _mut_nullbyte(payload: str) -> List[str]:
    return [payload + "%00", payload + "%00.html"]

def _mut_suffixslash(payload: str) -> List[str]:
    return [payload + "/", payload + ";/", payload + "/.", payload + "%2f"]

def _mut_wrap(payload: str) -> List[str]:
    return [
        "'" + payload,
        '"' + payload,
        "`" + payload,
        payload + "'",
        payload + '"',
        payload + ")",
    ]

_MUTATORS: Dict[str, Callable[[str], List[str]]] = {
    "case":        _mut_case,
    "urlencode":   _mut_urlencode,
    "double":      _mut_double,
    "unicode":     _mut_unicode,
    "nullbyte":    _mut_nullbyte,
    "suffixslash": _mut_suffixslash,
    "wrap":        _mut_wrap,
}

def apply_mutations(payloads: Sequence[str], enabled: Sequence[str],
                    cap: int = 0) -> List[str]:
    """
    Expand payloads with the enabled mutators. The original payloads are
    always kept first; mutated variants follow, de-duplicated. 'cap'
    bounds the total output (0 = unbounded).
    """
    enabled = [m for m in enabled if m in _MUTATORS]
    out: List[str] = list(payloads)
    if enabled:
        for base in payloads:
            for key in enabled:
                try:
                    out.extend(_MUTATORS[key](base))
                except Exception:
                    continue
    out = dedupe_keep_order(out)
    if cap and len(out) > cap:
        out = out[:cap]
    return out

def preview_mutations(payload: str, enabled: Sequence[str]) -> Dict[str, List[str]]:
    """Return a mapping mutator -> variants for a single payload (UI aid)."""
    result: "OrderedDict[str, List[str]]" = OrderedDict()
    for key, _desc in _MUTATION_KEYS:
        if key in enabled:
            try:
                result[key] = _MUTATORS[key](payload)
            except Exception:
                result[key] = []
    return result
