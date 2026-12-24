"""Detectors: find PII spans in text.

Regex-driven, with a Luhn check on candidate card numbers so random long digit
runs are not mistaken for credit cards. Detectors run in priority order and
overlapping matches are resolved in favour of the higher-priority type.
"""

from __future__ import annotations

import re
from typing import Callable, List, Optional, Tuple

from .types import Finding

_EMAIL = r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
_SSN = r"\b\d{3}-\d{2}-\d{4}\b"
_IP = r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
_IBAN = r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"
_API_KEY = (
    r"\b(?:sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,})\b"
)
_MAC = r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b"
_PHONE = (
    r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])"
    r"\d{2,4}[\s.-]\d{2,4}(?:[\s.-]\d{2,4})?(?!\w)"
)
# A card-shaped token: 13-19 digits, single spaces/dashes allowed, word-bounded.
_CARD_CANDIDATE = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")


def luhn_ok(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _simple(regex: str) -> Callable[[str], List[Tuple[int, int, str]]]:
    rx = re.compile(regex)
    return lambda text: [(m.start(), m.end(), m.group(0)) for m in rx.finditer(text)]


def _cards(text: str) -> List[Tuple[int, int, str]]:
    # Only card-shaped tokens that pass Luhn: high precision, no digit-soup mining.
    return [(m.start(), m.end(), m.group(0))
            for m in _CARD_CANDIDATE.finditer(text) if luhn_ok(m.group(0))]


# (type, detector) in priority order: earlier wins an overlap.
_DETECTORS: List[Tuple[str, Callable[[str], List[Tuple[int, int, str]]]]] = [
    ("EMAIL", _simple(_EMAIL)),
    ("API_KEY", _simple(_API_KEY)),
    ("IBAN", _simple(_IBAN)),
    ("CREDIT_CARD", _cards),
    ("SSN", _simple(_SSN)),
    ("MAC_ADDRESS", _simple(_MAC)),
    ("IP", _simple(_IP)),
    ("PHONE", _simple(_PHONE)),
]


def detect(text: str, types: Optional[List[str]] = None,
           extra: Optional[List[Tuple[str, str]]] = None) -> List[Finding]:
    detectors = list(_DETECTORS)
    if extra:
        detectors += [(name, _simple(pat)) for name, pat in extra]

    raw: List[Finding] = []
    for name, fn in detectors:
        if types is not None and name not in types:
            continue
        for start, end, value in fn(text):
            raw.append(Finding(name, start, end, value))

    # Resolve overlaps: keep the earliest-priority, then leftmost, longest.
    priority = {name: i for i, (name, _) in enumerate(detectors)}
    raw.sort(key=lambda f: (f.start, priority[f.type], -(f.end - f.start)))
    kept: List[Finding] = []
    for f in sorted(raw, key=lambda f: (priority[f.type], f.start)):
        if any(not (f.end <= k.start or f.start >= k.end) for k in kept):
            continue  # overlaps a higher-priority finding already kept
        kept.append(f)
    kept.sort(key=lambda f: f.start)
    return kept
