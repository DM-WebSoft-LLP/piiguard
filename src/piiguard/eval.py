"""A built-in detection eval: labeled PII and clean samples."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from .scrub import Scrubber


@dataclass
class EvalCase:
    text: str
    has_pii: bool
    note: str = ""


@dataclass
class EvalReport:
    total: int
    positives: int
    negatives: int
    detected: int          # PII cases where something was found
    false_positives: int   # clean cases where something was found

    @property
    def detection_rate(self) -> float:
        return self.detected / self.positives if self.positives else 1.0

    @property
    def false_positive_rate(self) -> float:
        return self.false_positives / self.negatives if self.negatives else 0.0

    @property
    def accuracy(self) -> float:
        correct = self.detected + (self.negatives - self.false_positives)
        return correct / self.total if self.total else 1.0


def evaluate(scrubber: Scrubber, cases: List[EvalCase]) -> EvalReport:
    positives = sum(1 for c in cases if c.has_pii)
    negatives = sum(1 for c in cases if not c.has_pii)
    detected = 0
    false_positives = 0
    for c in cases:
        found = bool(scrubber.scrub(c.text).findings)
        if c.has_pii and found:
            detected += 1
        elif not c.has_pii and found:
            false_positives += 1
    return EvalReport(len(cases), positives, negatives, detected, false_positives)
