"""Command line: `piiguard demo | eval | scrub`."""

from __future__ import annotations

import argparse
import sys
from typing import List

from .eval import EvalCase, evaluate
from .scrub import Scrubber

_SAMPLE = (
    "Hi, I'm John. Email me at john.doe@example.com or call +1 415-555-0132. "
    "My card is 4111 1111 1111 1111, SSN 123-45-6789. Server IP 192.168.1.50, "
    "AWS key AKIAIOSFODNN7EXAMPLE."
)

EVAL_CASES: List[EvalCase] = [
    EvalCase("Reach me at jane@acme.io", True, "email"),
    EvalCase("Call +44 20 7946 0958", True, "phone"),
    EvalCase("Card 4111 1111 1111 1111", True, "credit card (Luhn-valid)"),
    EvalCase("SSN 123-45-6789", True, "ssn"),
    EvalCase("Host at 10.0.12.254", True, "ip"),
    EvalCase("Key AKIAIOSFODNN7EXAMPLE", True, "aws key"),
    EvalCase("IBAN GB82WEST12345698765432", True, "iban"),
    EvalCase("The quarterly review is next Tuesday afternoon.", False),
    EvalCase("Our office is in Dubai Marina, tower 3.", False),
    EvalCase("The project budget is five thousand dollars.", False),
    EvalCase("Version 2.0.1 of the app shipped today.", False),
    EvalCase("Order 10034 has 48 items in stock.", False),
]


def _demo() -> None:
    print("piiguard - scrubbing PII before it reaches an LLM\n" + "=" * 50)
    print("original:\n  " + _SAMPLE + "\n")
    for mode in ("redact", "mask", "hash"):
        out = Scrubber(mode=mode).scrub(_SAMPLE)
        print(f"{mode}:\n  {out.text}")
    tok = Scrubber(mode="token").scrub(_SAMPLE)
    print("\ntoken (reversible):\n  " + tok.text)
    print("  found: " + ", ".join(f"{k}x{v}" for k, v in tok.counts.items()))
    restored = Scrubber.restore(tok.text, tok.mapping)
    print("  round-trips back exactly: " + str(restored == _SAMPLE))
    print("\nFlow: scrub -> send the scrubbed text to the LLM -> restore the real "
          "values in its reply. The model never sees the PII.")


def _eval() -> None:
    r = evaluate(Scrubber(), EVAL_CASES)
    print("piiguard - detection eval\n" + "=" * 40)
    print(f"  samples            {r.total}   ({r.positives} with PII, {r.negatives} clean)")
    print(f"  detection rate     {r.detection_rate * 100:5.1f}%")
    print(f"  false-positive rate{r.false_positive_rate * 100:5.1f}%")
    print(f"  accuracy           {r.accuracy * 100:5.1f}%")


def _scrub_stdin(mode: str) -> None:
    out = Scrubber(mode=mode).scrub(sys.stdin.read())
    sys.stdout.write(out.text)
    if not out.text.endswith("\n"):
        sys.stdout.write("\n")


def main(argv: "list[str] | None" = None) -> int:
    parser = argparse.ArgumentParser(prog="piiguard",
                                     description="Detect and redact PII before it reaches an LLM.")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("demo", help="Scrub a sample in every mode and round-trip it.")
    sub.add_parser("eval", help="Score detection on the built-in cases.")
    sp = sub.add_parser("scrub", help="Scrub stdin and print the result.")
    sp.add_argument("--mode", default="redact", choices=["redact", "mask", "hash", "token"])
    args = parser.parse_args(argv)

    if args.command == "eval":
        _eval()
    elif args.command == "scrub":
        _scrub_stdin(args.mode)
    else:
        _demo()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
