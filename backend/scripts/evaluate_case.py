"""Evaluate the pipeline on one or more synthetic case folders.

Usage (from backend/):
    python scripts/evaluate_case.py                                   # case01
    python scripts/evaluate_case.py tests/fixtures/synthetic/case01 --json results.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

from cybertrace.evaluation import run_and_evaluate, to_markdown  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cases", nargs="*", default=[str(BACKEND / "tests/fixtures/synthetic/case01")])
    ap.add_argument("--json", help="also write the full results to this file")
    args = ap.parse_args(argv)
    results = [run_and_evaluate(Path(c)) for c in args.cases]
    for r in results:
        print(to_markdown(r))
        print()
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2, default=str), encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
