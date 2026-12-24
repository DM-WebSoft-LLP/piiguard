"""piiguard - detect and redact PII before it reaches an LLM or your logs.

Emails, phones, Luhn-validated cards, SSNs, IPs, IBANs and API keys. Four modes
(redact, mask, token, hash), reversible tokenization, a built-in detection eval.
Zero-key, zero-dependency.
"""

from __future__ import annotations

from .detect import detect, luhn_ok
from .eval import EvalCase, EvalReport, evaluate
from .scrub import HASH, MASK, REDACT, TOKEN, Scrubber
from .types import Finding, Result

__version__ = "0.1.0"

__all__ = [
    "HASH",
    "MASK",
    "REDACT",
    "TOKEN",
    "EvalCase",
    "EvalReport",
    "Finding",
    "Result",
    "Scrubber",
    "__version__",
    "detect",
    "evaluate",
    "luhn_ok",
]
