import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cybertrace import case_service, custody, db, ingest
from cybertrace.adapters import UnsupportedEvidence, select_adapter, windows_events
from cybertrace.ransomware import analyse, single_indicator_baseline
from cybertrace.ransomware_eval import evaluate

BACKEND = Path(__file__).resolve().parent.parent
RW = BACKEND / "tests/fixtures/synthetic/ransomware"


# ------------------------------------------------------------------- adapter
def test_xml_export_parsed_with_utc_times_and_entities():
    evs = windows_events.parse(RW / "rw01/Security.xml")
    fails = [e for e in evs if e.action == "logon_failed"]
    assert len(fails) == 140
    logon = next(e for e in evs if e.action == "logon" and "198.51.100.23" in e.text)
    assert logon.timestamp.tzinfo is not None and "remote desktop" in logon.text
    types = {(x["type"], x["value"]) for x in logon.extra_entities}
    assert ("ipv4", "198.51.100.23") in types and ("user_account", "corp\\backup") in types
    assert ("host", "fs01.corp.local") in types
    cleared = next(e for e in evs if e.action == "log_cleared")
    assert cleared.attributes["fields"]["SubjectUserName"] == "svc_helpdesk"  # read from UserData


def test_utf16_export_and_bare_wevtutil_output(tmp_path):
    assert any(e.action == "file_access" for e in windows_events.parse(RW / "rw04/Security.xml"))
    raw = (RW / "rw02/System.xml").read_text(encoding="utf-8")
    bare = raw.split("<Events>", 1)[1].rsplit("</Events>", 1)[0]  # wevtutil qe ... /f:xml has no root element
    (tmp_path / "System.xml").write_text(bare, encoding="utf-8")
    assert [e.action for e in windows_events.parse(tmp_path / "System.xml")] == \
           [e.action for e in windows_events.parse(RW / "rw02/System.xml")]


def test_adapter_selection(tmp_path):
    assert select_adapter(RW / "rw01/Sysmon.xml", "Sysmon.xml") is windows_events
    (tmp_path / "other.xml").write_text("<root><a>1</a></root>")
    with pytest.raises(UnsupportedEvidence, match="not a Windows event log"):
        select_adapter(tmp_path / "other.xml", "other.xml")
    if windows_events.unavailable_evtx():
        (tmp_path / "x.evtx").write_bytes(b"ElfFile\x00" + b"\x00" * 100)
        with pytest.raises(UnsupportedEvidence, match="python-evtx"):
            select_adapter(tmp_path / "x.evtx", "x.evtx")


# ------------------------------------------------------------------ analysis
def rec(t, action, fields, computer="H1", ref=None):
    return {"time": t, "event_id": 0, "family": "sysmon", "channel": "", "computer": computer, "fields": fields,
            "action": action, "ref": ref or f"r{t.timestamp()}"}


T = datetime(2026, 1, 1, 10, tzinfo=timezone.utc)


def test_listing_shadows_is_not_deleting_them():
    r = analyse([rec(T, "process_created", {"CommandLine": "vssadmin list shadows"})])
    assert not r["matched"] and not any(s["matched"] for s in r["stages"])


def test_renames_without_original_extension_are_not_recognised():
    # documented limitation: ransomware that replaces names entirely is not caught by the rename rule
    recs = [rec(T + timedelta(seconds=i), "file_created", {"TargetFilename": f"C:\\d\\{i:08x}.zzz"}) for i in range(200)]
    assert not analyse(recs)["matched"]


def test_shortcuts_spread_over_a_day_are_not_encryption():
    recs = [rec(T + timedelta(minutes=10 * i), "file_created",
                {"TargetFilename": f"C:\\Users\\a\\Recent\\report_{i}.pdf.lnk"}) for i in range(80)]
    assert not analyse(recs)["matched"]


def test_burst_of_renames_is_encryption():
    recs = [rec(T + timedelta(seconds=i), "file_created", {"TargetFilename": f"C:\\d{i % 4}\\f{i}.docx.abc"})
            for i in range(60)]
    r = analyse(recs)
    assert r["matched"] and r["encryption"][0]["files"] == 60 and r["encryption"][0]["extension"] == ".abc"


# --------------------------------------------------------------- evaluation
def test_suite_scores():
    r = evaluate(RW)
    assert r["cyber_trace"] == {"TP": 4, "FP": 0, "TN": 2, "FN": 0}
    assert r["baseline"]["FP"] == 1  # the IT onboarding case
    assert r["stages"]["precision"] == 1.0 and r["stages"]["recall"] == 1.0
    assert r["entry_correct"] == "4/4" and r["encryption_exact"] == "5/5" and r["notes_correct"] == "4/4"
    assert r["max_time_error_s"] == 0.0


def test_generator_is_deterministic(tmp_path):
    spec = importlib.util.spec_from_file_location("g", BACKEND / "scripts/generate_ransomware_suite.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.main(str(tmp_path))
    for p in sorted(RW.rglob("*")):
        if p.is_file():
            assert (tmp_path / p.relative_to(RW)).read_bytes() == p.read_bytes(), str(p.relative_to(RW))


# ------------------------------------------------------------- case pipeline
def test_rw01_case_report(conn, settings):
    case = db.create_case(conn, {"complaint_no": "RW-1", "category": "Ransomware"}, "o")
    for f in sorted((RW / "rw01").glob("*.xml")):
        with open(f, "rb") as fh:
            ev = custody.store_upload(conn, settings, case_id=case["case_id"], stream=fh, original_name=f.name, actor="o")
        ingest.ingest_evidence(conn, settings, ev["evidence_id"], "o")
    a = case_service.analyse_case(conn, settings, case["case_id"])
    pbs = {p["playbook"]: p for p in a["playbooks"]}
    assert pbs["ransomware"]["matched"] and pbs["ransomware"]["confidence"] == "high"
    assert not pbs["upi_fraud"]["matched"] and not pbs["insider_threat"]["matched"]
    assert any(len(c["sources"]) >= 2 for c in a["clusters"])  # Security / System / Sysmon linked
    assert a["timeline"]["gaps"] == []  # quiet periods in event logs are not gaps
    html = case_service.generate_report(conn, settings, case["case_id"], "o")
    for needle in ("Ransomware attack", "Isolate FS01.corp.local", "Block 198.51.100.23", "HOW_TO_RESTORE_FILES.txt",
                   "svc_helpdesk", "nomoreransom.org", "vssadmin.exe delete shadows"):
        assert needle in html, needle
    assert "EventRecordID" in html and "MIME part None" not in html
    assert html.count("<tr>") < 120  # timeline lists the attack steps, not all 574 events
