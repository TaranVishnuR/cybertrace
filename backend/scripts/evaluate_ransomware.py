"""Score ransomware reconstruction on the synthetic Windows event log cases.

Usage (from backend/):  python scripts/evaluate_ransomware.py [--out results]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

from cybertrace.ransomware_eval import evaluate, to_markdown  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cases", default=str(BACKEND / "tests/fixtures/synthetic/ransomware"))
    ap.add_argument("--out", default=str(BACKEND / "results"))
    args = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    r = evaluate(Path(args.cases))
    md = to_markdown(r)
    print(md)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "ransomware_synthetic.md").write_text(md, encoding="utf-8", newline="\n")
    (out / "ransomware_synthetic.json").write_text(json.dumps(r, indent=2, default=str) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
