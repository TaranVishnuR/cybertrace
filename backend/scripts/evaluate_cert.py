"""Score insider-threat detection on a CERT dataset folder against its answer key.

Real CERT r4.2 (after unpacking r4.2.tar.bz2 and answers.tar.bz2 outside the repo):
    python scripts/evaluate_cert.py --data D:/datasets/cert/r4.2 --answers D:/datasets/cert/answers
Synthetic copy used for development and tests:
    python scripts/evaluate_cert.py --synthetic

Real CERT r5.2 (scored against the same answers folder; release chosen with --dataset):
    python scripts/evaluate_cert.py --data E:/dataset/r5.2 --answers E:/dataset/answers --dataset 5.2

Long runs: add --checkpoint E:/dataset/r52.ckpt; if the PC restarts, run the SAME command again and it
continues from the last checkpoint (every 5M rows and after each file) instead of starting over.

Both detector versions are scored from one pass (--versions v1,v2 by default; v1 is reported first).
Options: --skip-http (much faster; leak-site, job-site and keylogger indicators cannot fire),
         --out results  (writes insider_<name>.md and .json)
The full r4.2 http.csv is very large; expect several minutes.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

from cybertrace.cert_eval import evaluate, to_markdown  # noqa: E402

SYNTHETIC = BACKEND / "tests/fixtures/synthetic/cert_small"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", help="folder with logon.csv, device.csv, file.csv, email.csv, http.csv")
    ap.add_argument("--answers", help="folder with insiders.csv and the per-incident files")
    ap.add_argument("--dataset", default="4.2", help="release in insiders.csv to score (default 4.2)")
    ap.add_argument("--synthetic", action="store_true", help="use the bundled synthetic CERT-format data")
    ap.add_argument("--skip-http", action="store_true")
    ap.add_argument("--versions", default="v1,v2", help="detector versions to score, first one at the top level")
    ap.add_argument("--checkpoint", help="file to save progress to; run the same command again to continue after a crash")
    ap.add_argument("--checkpoint-every", type=int, default=5_000_000, help="rows between checkpoints (default 5,000,000)")
    ap.add_argument("--out", default=str(BACKEND / "results"))
    args = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if args.synthetic:
        data, answers, name = SYNTHETIC, SYNTHETIC / "answers", "synthetic"
    elif args.data and args.answers:
        data, answers, name = Path(args.data), Path(args.answers), f"cert_r{args.dataset}"
    else:
        ap.error("give --data and --answers, or --synthetic")
    for f in ("logon.csv", "device.csv"):
        if not (data / f).exists():
            ap.error(f"{data / f} not found")
    r = evaluate(data, answers, args.dataset, skip=("http.csv",) if args.skip_http else (),
                 versions=tuple(v.strip() for v in args.versions.split(",") if v.strip()),
                 checkpoint=Path(args.checkpoint) if args.checkpoint else None, checkpoint_every=args.checkpoint_every,
                 progress=lambda m: print("  ", m, flush=True))
    md = to_markdown(r)
    print(md)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    suffix = "_nohttp" if args.skip_http else ""
    (out / f"insider_{name}{suffix}.md").write_text(md, encoding="utf-8", newline="\n")
    (out / f"insider_{name}{suffix}.json").write_text(json.dumps(r, indent=2, default=str) + "\n", encoding="utf-8",
                                                       newline="\n")
    print(f"Wrote {out / f'insider_{name}{suffix}.md'}")
    if args.checkpoint and Path(args.checkpoint).exists():
        Path(args.checkpoint).unlink()   # results are written; a later run starts fresh
        print(f"Removed checkpoint {args.checkpoint}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
