"""Core value objects."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class Finding:
    type: str      # EMAIL, PHONE, CREDIT_CARD, SSN, IP, IBAN, API_KEY
    start: int
    end: int
    value: str     # the raw matched text


@dataclass
class Result:
    text: str                                   # the scrubbed text
    findings: List[Finding] = field(default_factory=list)
    mapping: Dict[str, str] = field(default_factory=dict)   # token -> original (token mode)

    @property
    def clean(self) -> bool:
        return not self.findings

    @property
    def counts(self) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for f in self.findings:
            out[f.type] = out.get(f.type, 0) + 1
        return out
