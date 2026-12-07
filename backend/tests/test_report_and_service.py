import hashlib
import importlib.util
import io
import json
from pathlib import Path

from cybertrace import case_service, custody, db, ingest

CASE = Path(__file__).parent / "fixtures/synthetic/case01"
TRUTH = json.loads((CASE / "ground_truth.json").read_text(encoding="utf-8"))


def load_case01(conn, settings, case):
    for name in TRUTH["files"].values():
        with open(CASE / name, "rb") as f:
            ev = custody.store_upload(conn, settings, case_id=case["case_id"], stream=f,
                                      original_name=name, actor="officer-1")
        ingest.ingest_evidence(conn, settings, ev["evidence_id"], "officer-1")


def test_report_contents_and_audit(conn, settings, case):
    load_case01(conn, settings, case)
    html = case_service.generate_report(conn, settings, case["case_id"], "officer-9")
    assert html.startswith("<!DOCTYPE html>")
    for needle in ("Rs 74,999.00", "kyc.verify@ybl", "430312345678", "between 19:15 and 19:22",
                   "imitates SBI", "✔ matches", "Investigative aid", "NCRP-2026-000123"):
        assert needle in html, needle
    assert "482913" not in html  # OTP masked everywhere
    assert "<script" not in html.lower() and "http://" not in html.replace("http://www.w3", "")  # self-contained
    last = db.list_audit(conn, case["case_id"])[-1]
    assert last["action"] == "REPORT_GENERATED" and last["actor"] == "officer-9"
    assert last["sha256_after"] == hashlib.sha256(html.encode("utf-8")).hexdigest()


def test_report_flags_tampered_evidence(conn, settings, case):
    load_case01(conn, settings, case)
    ev = db.list_evidence(conn, case["case_id"])[0]
    custody.working_file(settings, ev).write_bytes(b"tampered")
    html = case_service.generate_report(conn, settings, case["case_id"], "officer-1")
    assert "✘ CHANGED" in html


def test_report_escapes_hostile_evidence(conn, settings, case):
    chat = ("30/10/26, 7:05 pm - <img src=x onerror=alert(1)>: <script>alert('x')</script> KYC blocked, "
            "update immediately https://evil.test/a\n30/10/26, 7:06 pm - B: ok\n").encode()
    ev = custody.store_upload(conn, settings, case_id=case["case_id"], stream=io.BytesIO(chat),
                              original_name="WhatsApp Chat with X.txt", actor="o")
    ingest.ingest_evidence(conn, settings, ev["evidence_id"], "o")
    html = case_service.generate_report(conn, settings, case["case_id"], "<b>o</b>")
    assert "<script>alert" not in html and "<img src=x" not in html and "<b>o</b>" not in html
    assert "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;" in html


def test_run_playbooks_tags_events_and_audits(conn, settings, case):
    load_case01(conn, settings, case)
    pb = next(p for p in case_service.run_playbooks(conn, settings, case["case_id"], "officer-1")
              if p["playbook"] == "upi_fraud")
    tagged = {r[0] for r in conn.execute("SELECT event_id FROM events WHERE scenario_tag = 'upi_fraud'")}
    assert tagged == set(pb["event_ids"]) and len(tagged) >= 10
    last = db.list_audit(conn, case["case_id"])[-1]
    assert last["action"] == "PLAYBOOKS_RUN" and json.loads(last["detail"])["upi_fraud"]["confidence"] == "high"


def test_analysis_excludes_complainant_phone(conn, settings):
    c = db.create_case(conn, {"complaint_no": "X-1", "category": "fraud",
                              "complainant_phone": "+91 70000 12345"}, "o")
    load_case01(conn, settings, c)
    a = case_service.analyse_case(conn, settings, c["case_id"])
    assert all(b["entity_value"] != "+917000012345" for cl in a["clusters"] for b in cl["bridging_entities"])


def test_list_cases_counts_evidence(conn, settings, case):
    load_case01(conn, settings, case)
    (row,) = db.list_cases(conn)
    assert row["evidence_count"] == 5 and row["ncrp_complaint_no"] == "NCRP-2026-000123"


def test_demo_loader_is_idempotent(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CYBERTRACE_DATA_DIR", str(tmp_path / "demo"))
    spec = importlib.util.spec_from_file_location(
        "loader", Path(__file__).resolve().parent.parent / "scripts/load_demo_case.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.main(["--ingest"]) == 0
    assert mod.main([]) == 0
    out = capsys.readouterr().out
    assert out.count("already loaded") == 4 and "MOCK-2026-0004" in out


def test_portal_is_labelled_as_mock():
    html = (Path(__file__).resolve().parent.parent / "cybertrace/static/portal.html").read_text(encoding="utf-8")
    assert "NOT A GOVERNMENT WEBSITE" in html and "data-cybertrace-case-id" in html
