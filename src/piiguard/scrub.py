"""The Scrubber: detect PII and replace it, with four strategies.

  redact  ->  [EMAIL]              (gone)
  mask    ->  j***@example.com     (shape kept, value hidden)
  token   ->  [EMAIL_1]            (reversible: restore() puts it back)
  hash    ->  [EMAIL:3f9a]         (stable pseudonym, not reversible)
"""

from __future__ import annotations

import hashlib
from typing import Dict, List, Optional, Tuple

from .detect import detect
from .types import Finding, Result

REDACT = "redact"
MASK = "mask"
TOKEN = "token"
HASH = "hash"


def _mask(f: Finding) -> str:
    value = f.value
    if f.type == "EMAIL":
        name, _, domain = value.partition("@")
        shown = (name[0] if name else "") + "***"
        return f"{shown}@{domain}"
    if f.type == "IP":
        return value.rsplit(".", 1)[0] + ".***"
    tail = value[-4:]
    return "*" * max(0, len(value) - len(tail)) + tail


def _hash(f: Finding) -> str:
    digest = hashlib.sha256(f.value.encode()).hexdigest()[:4]
    return f"[{f.type}:{digest}]"


class Scrubber:
    """Detect PII and scrub it out of text.

    >>> s = Scrubber()
    >>> s.scrub("mail me at a@b.com").text
    'mail me at [EMAIL]'
    """

    def __init__(self, mode: str = REDACT, types: Optional[List[str]] = None,
                 extra: Optional[List[Tuple[str, str]]] = None) -> None:
        self.mode = mode
        self.types = types
        self.extra = extra   # custom (TYPE, regex) patterns, e.g. ("EMPLOYEE_ID", r"EMP\d{6}")

    def scrub(self, text: str, mode: Optional[str] = None) -> Result:
        mode = mode or self.mode
        findings = detect(text, self.types, self.extra)
        mapping: Dict[str, str] = {}
        token_for: Dict[str, str] = {}   # original value -> token (stable within a call)
        counter: Dict[str, int] = {}

        def replacement(f: Finding) -> str:
            if mode == REDACT:
                return f"[{f.type}]"
            if mode == MASK:
                return _mask(f)
            if mode == HASH:
                return _hash(f)
            # TOKEN (reversible)
            if f.value in token_for:
                return token_for[f.value]
            counter[f.type] = counter.get(f.type, 0) + 1
            token = f"[{f.type}_{counter[f.type]}]"
            token_for[f.value] = token
            mapping[token] = f.value
            return token

        out = text
        for f in sorted(findings, key=lambda f: f.start, reverse=True):
            out = out[: f.start] + replacement(f) + out[f.end :]
        return Result(text=out, findings=findings, mapping=mapping)

    @staticmethod
    def restore(text: str, mapping: Dict[str, str]) -> str:
        """Reverse a token-mode scrub: put the original values back."""
        for token, original in mapping.items():
            text = text.replace(token, original)
        return text
