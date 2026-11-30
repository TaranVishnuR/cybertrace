"""Score cyberbullying analysis on the synthetic suite, or the message classifier on a labelled CSV.

Usage (from backend/):
    python scripts/evaluate_bullying.py [--out results]
    python scripts/evaluate_bullying.py --csv path/to/data.csv --text-col tweet_text --label-col cyberbullying_type
        [--positive religion,age,gender,ethnicity,other_cyberbullying] [--limit 20000]

The CSV is read where it is; keep public datasets outside the repository.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

from cybertrace.bullying_eval import csv_to_markdown, evaluate, score_csv, to_markdown  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cases", default=str(BACKEND / "tests/fixtures/synthetic/bullying"))
    ap.add_argument("--out", default=str(BACKEND / "results"))
    ap.add_argument("--csv")
    ap.add_argument("--text-col")
    ap.add_argument("--label-col")
    ap.add_argument("--positive", help="comma-separated label values that mean abusive (default: anything not 0/false/not_cyberbullying)")
    ap.add_argument("--limit", type=int)
    args = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    if args.csv:
        if not (args.text_col and args.label_col):
            ap.error("--csv needs --text-col and --label-col")
        pos = {p.strip().lower() for p in args.positive.split(",")} if args.positive else None
        r = score_csv(Path(args.csv), args.text_col, args.label_col, positive=pos, limit=args.limit)
        md, stem = csv_to_markdown(r, args.csv), "bullying_csv_" + Path(args.csv).stem
    else:
        r = evaluate(Path(args.cases))
        md, stem = to_markdown(r), "bullying_synthetic"
    print(md)
    (out / f"{stem}.md").write_text(md, encoding="utf-8", newline="\n")
    (out / f"{stem}.json").write_text(json.dumps(r, indent=2, default=str, ensure_ascii=False) + "\n",
                                      encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
