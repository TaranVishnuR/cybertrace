"""Load demo complaints into the CyberTrace database.

  MOCK-2026-0001  UPI fraud (synthetic case 01: chats, e-mail, two bank statements)
  MOCK-2026-0002  insider threat (one employee's logs from the synthetic CERT-format data)
  MOCK-2026-0003  ransomware (Windows Security, System and Sysmon logs of a file server)
  MOCK-2026-0004  cyberbullying (WhatsApp exports: harassment by an unknown number + a friend's chat)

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

sys.path.insert(0, str(BACKEND / "scripts"))
from cert_extract_user import extract  # noqa: E402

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
RANSOMWARE_DIR = BACKEND / "tests/fixtures/synthetic/ransomware/rw01"
RANSOMWARE_COMPLAINT = {
    "complaint_no": "MOCK-2026-0003",
    "category": "Ransomware",
    "complainant_name": "Corp Ltd IT team (synthetic)",
    "description": "Files on the file server FS01 became unreadable overnight and a HOW_TO_RESTORE_FILES note "
                   "appeared. IT exported the server's Security, System and Sysmon event logs. SYNTHETIC DEMO DATA.",
}
BULLYING_DIR = BACKEND / "tests/fixtures/synthetic/bullying/cb01"
BULLYING_COMPLAINT = {
    "complaint_no": "MOCK-2026-0004",
    "category": "Cyber Bullying / Stalking",
    "complainant_name": "Priya Sharma (synthetic)",
    "complainant_phone": "+91 70000 61402",
    "description": "An unknown number has been sending abusive messages for several days, kept going after I asked "
                   "them to stop, and is now threatening to make my photos viral and come to my house. "
                   "SYNTHETIC DEMO DATA.",
    "incident_date": "2026-10-05",
}
INSIDER_USER = "QMC5071"
INSIDER_COMPLAINT = {
    "complaint_no": "MOCK-2026-0002",
    "category": "Data Theft / Insider",
    "complainant_name": "DTAA Corp security team (synthetic)",
    "description": f"Suspected leak of confidential plans by employee {INSIDER_USER}, who left the company. "
                   "Organisation supplied the employee's logon, USB, file, e-mail and web logs. SYNTHETIC DEMO DATA.",
}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ingest", action="store_true", help="also process the uploaded files")
    args = ap.parse_args(argv)

    settings = get_settings()
    ensure_dirs(settings)
    conn = db.connect(settings)
    db.init_db(conn)
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        info = extract(BACKEND / "tests/fixtures/synthetic/cert_small", INSIDER_USER, Path(tmp))
        INSIDER_COMPLAINT["logs_end_date"] = info["logs_end_date"]
        insider_files = sorted(Path(tmp).iterdir())
        for complaint, files in ((COMPLAINT, [CASE_DIR / n for n in json.loads(
                (CASE_DIR / "ground_truth.json").read_text(encoding="utf-8"))["files"].values()]),
                                 (INSIDER_COMPLAINT, insider_files),
                                 (RANSOMWARE_COMPLAINT, sorted(RANSOMWARE_DIR.glob("*.xml"))),
                                 (BULLYING_COMPLAINT, sorted(BULLYING_DIR.glob("*.txt")))):
            existing = conn.execute("SELECT case_id FROM cases WHERE ncrp_complaint_no = ?",
                                    (complaint["complaint_no"],)).fetchone()
            if existing:
                print(f"Demo complaint {complaint['complaint_no']} already loaded: case {existing['case_id']}")
                continue
            case = db.create_case(conn, complaint, actor="demo-loader")
            for path in files:
                with open(path, "rb") as f:
                    ev = custody.store_upload(conn, settings, case_id=case["case_id"], stream=f,
                                              original_name=path.name, actor="demo-loader")
                if args.ingest:
                    ingest.ingest_evidence(conn, settings, ev["evidence_id"], "demo-loader")
                print(f"  uploaded {path.name}")
            print(f"Demo complaint {complaint['complaint_no']} loaded as case {case['case_id']}")
    print(f"(data: {settings.data_dir})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
