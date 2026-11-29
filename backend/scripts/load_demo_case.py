"""Load synthetic case 01 into the CyberTrace database as a demo complaint.

The files are uploaded (hashed, stored read-only, audited) but NOT processed,
so the demo can show the extension doing the processing and analysis.

Usage (from backend/, with the same CYBERTRACE_DATA_DIR as the server):
    python scripts/load_demo_case.py            # upload only
    python scripts/load_demo_case.py --ingest   # also process the files
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

from cybertrace import custody, db, ingest  # noqa: E402
from cybertrace.settings import ensure_dirs, get_settings  # noqa: E402

CASE_DIR = BACKEND / "tests/fixtures/synthetic/case01"
COMPLAINT = {
    "complaint_no": "MOCK-2026-0001",
    "category": "Online Financial Fraud",
    "complainant_name": "Ananya Rao (synthetic)",
    "complainant_phone": "+91 90000 00001",
    "description": "Received an SBI KYC update message, shared an OTP and lost Rs 74,999 over two UPI payments. "
                   "SYNTHETIC DEMO DATA.",
    "incident_date": "2026-10-30",
}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ingest", action="store_true", help="also process the uploaded files")
    args = ap.parse_args(argv)

    settings = get_settings()
    ensure_dirs(settings)
    conn = db.connect(settings)
    db.init_db(conn)
    existing = conn.execute("SELECT case_id FROM cases WHERE ncrp_complaint_no = ?",
                            (COMPLAINT["complaint_no"],)).fetchone()
    if existing:
        print(f"Demo complaint already loaded: case {existing['case_id']} (data: {settings.data_dir})")
        return 0
    case = db.create_case(conn, COMPLAINT, actor="demo-loader")
    truth = json.loads((CASE_DIR / "ground_truth.json").read_text(encoding="utf-8"))
    for name in truth["files"].values():
        with open(CASE_DIR / name, "rb") as f:
            ev = custody.store_upload(conn, settings, case_id=case["case_id"], stream=f,
                                      original_name=name, actor="demo-loader")
        if args.ingest:
            ingest.ingest_evidence(conn, settings, ev["evidence_id"], "demo-loader")
        print(f"  uploaded {name}")
    print(f"Demo complaint {COMPLAINT['complaint_no']} loaded as case {case['case_id']} (data: {settings.data_dir})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
