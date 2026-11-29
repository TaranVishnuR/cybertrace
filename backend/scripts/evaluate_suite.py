"""Evaluate case01 plus the generated suite and write report-ready results.

Usage (from backend/):
    python scripts/evaluate_suite.py                 # writes results/summary.md, per_case.csv, results.json
    python scripts/evaluate_suite.py --out my_results --no-ocr
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

from cybertrace.suite import aggregate, evaluate_cases, ocr_robustness, write_outputs  # noqa: E402

FIXTURES = BACKEND / "tests/fixtures/synthetic"


def case_dirs() -> list[Path]:
    return [FIXTURES / "case01"] + sorted(p for p in (FIXTURES / "suite").iterdir() if p.is_dir())


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(BACKEND / "results"))
    ap.add_argument("--no-ocr", action="store_true", help="skip the OCR robustness study")
    args = ap.parse_args(argv)
    dirs = case_dirs()
    results = evaluate_cases(dirs)
    agg = aggregate(results)
    ocr = {"skipped": "--no-ocr"} if args.no_ocr else ocr_robustness(dirs)
    paths = write_outputs(results, agg, ocr, Path(args.out))
    print(paths["md"].read_text(encoding="utf-8"))
    print("Wrote:", ", ".join(str(p) for p in paths.values()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
