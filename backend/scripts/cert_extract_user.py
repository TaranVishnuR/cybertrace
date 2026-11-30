"""Extract one user's logs from a CERT dataset folder into small files for a case.

Writes logon.csv, device.csv, file.csv, email.csv and http.csv containing every
row of that user (their full history, so their normal behaviour is known),
plus other users' logon rows on the PCs this user touched, so it is clear whose
dedicated machine each PC is. Upload the output files as evidence of one complaint.

Usage (from backend/):
    python scripts/cert_extract_user.py --data D:/datasets/cert/r4.2 --user ABC0123 --out D:/cases/ABC0123
    python scripts/cert_extract_user.py --synthetic --user QMC5071 --out ../demo_insider_case
"""
from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

from cybertrace.cert_format import FILES, parse_date  # noqa: E402

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))


def extract(data: Path, user: str, out: Path) -> dict:
    """Write the case files; returns row counts and "logs_end_date" (last date in the organisation's logon log)."""
    out.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}
    pcs: set[str] = set()
    for name in FILES:  # pass 1: the user's own rows (and the PCs they used)
        src = data / name
        if not src.exists():
            continue
        with open(src, newline="", encoding="utf-8", errors="replace") as f, \
                open(out / name, "w", newline="", encoding="utf-8") as g:
            r, w = csv.reader(f), csv.writer(g, lineterminator="\n")
            header = next(r, None)
            if header and not header[0].startswith("{"):
                w.writerow(header)
            elif header and len(header) > 2 and header[2] == user:
                w.writerow(header)
            n = 0
            for row in r:
                if len(row) > 3 and row[2] == user:
                    w.writerow(row)
                    pcs.add(row[3])
                    n += 1
            counts[name] = n
    src = data / "logon.csv"  # pass 2: other users' logons on those PCs (who owns which PC)
    if src.exists():
        with open(src, newline="", encoding="utf-8", errors="replace") as f, \
                open(out / "logon.csv", "a", newline="", encoding="utf-8") as g:
            r, w = csv.reader(f), csv.writer(g, lineterminator="\n")
            next(r, None)
            n = 0
            last = None
            for row in r:
                if len(row) > 4:
                    try:
                        d = parse_date(row[1]).date()
                        last = d if last is None or d > last else last
                    except ValueError:
                        pass
                if len(row) > 4 and row[2] != user and row[3] in pcs and row[4].strip().lower() == "logon":
                    w.writerow(row)
                    n += 1
            counts["logon.csv (other users on the same PCs)"] = n
            counts["logs_end_date"] = last.isoformat() if last else None
    return counts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data")
    ap.add_argument("--synthetic", action="store_true")
    ap.add_argument("--user", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    data = BACKEND / "tests/fixtures/synthetic/cert_small" if args.synthetic else Path(args.data or "")
    if not (data / "logon.csv").exists():
        ap.error(f"{data} has no logon.csv")
    info = extract(data, args.user, Path(args.out))
    end = info.pop("logs_end_date", None)
    for k, v in info.items():
        print(f"  {k}: {v:,} rows")
    print(f"Wrote case files to {args.out}")
    if end:
        print(f"The organisation's logs run until {end}: enter this as the complaint's "
              f"'logs cover until' date so a departure can be recognised.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
