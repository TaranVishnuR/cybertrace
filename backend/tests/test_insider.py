import hashlib
import importlib.util
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from cybertrace import case_service, custody, db, ingest
from cybertrace.adapters import cert_logs, select_adapter
from cybertrace.cert_eval import evaluate, load_answers
from cybertrace.cert_format import read_file
from cybertrace.insider import Activity, analyse

BACKEND = Path(__file__).resolve().parent.parent
CERT = BACKEND / "tests/fixtures/synthetic/cert_small"


def _script(name):
    spec = importlib.util.spec_from_file_location(name, BACKEND / f"scripts/{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ------------------------------------------------------------------ analyzer
def workdays(user, n=30, start=datetime(2010, 1, 4), pc="PC-1"):
    acts, d = [], start
    while len([a for a in acts if a.kind == "logon"]) < n:
        if d.weekday() < 5:
            acts.append(Activity(user, d.replace(hour=9), "logon", pc))
            acts.append(Activity(user, d.replace(hour=12), "http", pc, {"url": "http://news.test/a"}))
            acts.append(Activity(user, d.replace(hour=17), "logoff", pc))
        d += timedelta(days=1)
    return acts, d


def test_p1_pattern_after_hours_usb_leak():
    acts, d = workdays("U1")
    t = d.replace(hour=22)
    acts += [Activity("U1", t, "logon", "PC-1", ref="r1"), Activity("U1", t, "usb_connect", "PC-1", ref="r2"),
             Activity("U1", t, "http", "PC-1", {"url": "http://wikileaks.org/upload"}, ref="r3")]
    (r,) = analyse(acts, keep_refs=True)
    assert r["flagged"] and [p["pattern"] for p in r["patterns"]] == ["P1"]
    kinds = {i["indicator"] for i in r["indicators"]}
    assert {"new_after_hours", "new_usb", "leak_site"} <= kinds
    assert any("r3" in i["refs"] for i in r["indicators"])


def test_habitual_behaviour_is_not_new():
    acts, d = workdays("U2")
    for a in list(acts):  # this user always works late and uses USB
        if a.kind == "logon":
            acts += [Activity("U2", a.ts.replace(hour=21), "logon", "PC-1"),
                     Activity("U2", a.ts.replace(hour=21), "usb_connect", "PC-1")]
    acts += [Activity("U2", d.replace(hour=21), "logon", "PC-1"), Activity("U2", d.replace(hour=21), "usb_connect", "PC-1")]
    assert analyse(acts) == []


def test_p2_job_hunting_then_usb_burst():
    acts, d = workdays("U3", 40)
    for a in [x for x in acts if x.kind == "logon"][::3]:  # routine light USB use
        acts.append(Activity("U3", a.ts.replace(hour=11), "usb_connect", "PC-1"))
    for k in range(3):
        acts += [Activity("U3", (d + timedelta(days=k)).replace(hour=13), "http", "PC-1",
                          {"url": "http://www.careerbuilder.test/jobs"}) for _ in range(3)]
    burst = d + timedelta(days=10)
    acts += [Activity("U3", burst.replace(hour=16, minute=m), "usb_connect", "PC-1") for m in range(10)]
    (r,) = analyse(acts)
    assert [p["pattern"] for p in r["patterns"]] == ["P2"] and r["flagged"]


def test_departure_detected_against_organisation_end():
    acts, d = workdays("U4", 30)
    other, _ = workdays("U5", 60)
    t = d.replace(hour=15)
    acts += [Activity("U4", t, "usb_connect", "PC-1"), Activity("U4", t, "http", "PC-1", {"url": "http://wikileaks.org/x"})]
    res = {r["user"]: r for r in analyse(acts + other)}
    assert res["U4"]["departed"] is True


# ------------------------------------------------------------- CERT format
def test_reader_accepts_files_without_header(tmp_path):
    lines = (CERT / "device.csv").read_text().splitlines()
    (tmp_path / "device.csv").write_text("\n".join(lines[1:]) + "\n")
    assert sum(1 for _ in read_file(tmp_path / "device.csv")) == len(lines) - 1


def test_answers_have_incident_days():
    ans = load_answers(CERT / "answers", "4.2")
    assert len(ans) == 5 and {v["scenario"] for v in ans.values()} == {1, 2, 3}
    assert all(v["days"] for v in ans.values())


# ---------------------------------------------------------------- evaluation
def test_synthetic_evaluation():
    r = evaluate(CERT, CERT / "answers", "4.2")
    assert r["detector"]["precision"] == 1.0 and r["detector"]["recall"] == 1.0
    assert r["precision_at_k"] == 1.0 and r["localised"] == "5/5"
    assert r["decoy_false_alarms"] == []
    assert r["baseline"]["precision"] < 1.0  # static rules flag habitual late USB users


def test_skip_http_loses_web_indicators():
    r = evaluate(CERT, CERT / "answers", "4.2", skip=("http.csv",))
    assert r["detector"]["recall"] < 1.0


def test_generator_is_deterministic(tmp_path):
    _script("generate_cert_synthetic").main(str(tmp_path))
    for p in sorted(CERT.rglob("*")):
        if p.is_file():
            q = tmp_path / p.relative_to(CERT)
            assert q.read_bytes() == p.read_bytes(), f"{p.relative_to(CERT)}: run python scripts/generate_cert_synthetic.py"


# ------------------------------------------------------------- case pipeline
@pytest.mark.parametrize("user,pattern", [("QMC5071", "P1"), ("KDG7541", "P2"), ("FWH9333", "P3")])
def test_extracted_case_through_pipeline(tmp_path, conn, settings, user, pattern):
    _script("cert_extract_user").extract(CERT, user, tmp_path / "case")
    case = db.create_case(conn, {"complaint_no": f"INS-{user}", "category": "Data Theft / Insider"}, "o")
    for f in sorted((tmp_path / "case").iterdir()):
        assert select_adapter(f, f.name) is cert_logs
        with open(f, "rb") as fh:
            ev = custody.store_upload(conn, settings, case_id=case["case_id"], stream=fh, original_name=f.name, actor="o")
        ingest.ingest_evidence(conn, settings, ev["evidence_id"], "o")
    pbs = {p["playbook"]: p for p in case_service.analyse_case(conn, settings, case["case_id"])["playbooks"]}
    ins = pbs["insider_threat"]
    assert ins["matched"] and ins["confidence"] == "high" and user in ins["summary"]["flagged_users"]
    assert pattern in ins["summary"]["cards"][2]["value"]
    assert not pbs["upi_fraud"]["matched"]
    html = case_service.generate_report(conn, settings, case["case_id"], "o")
    assert f"Review user {user}" in html and "Insider threat" in html and "How it happened" in html


def test_single_person_case_with_logs_end_date(tmp_path, conn, settings):
    info = _script("cert_extract_user").extract(CERT, "QMC5071", tmp_path / "case")
    assert info["logs_end_date"] == "2010-05-09"
    case = db.create_case(conn, {"complaint_no": "INS-END", "category": "Data Theft / Insider",
                                 "logs_end_date": info["logs_end_date"]}, "o")
    for f in sorted((tmp_path / "case").iterdir()):
        with open(f, "rb") as fh:
            ev = custody.store_upload(conn, settings, case_id=case["case_id"], stream=fh, original_name=f.name, actor="o")
        ingest.ingest_evidence(conn, settings, ev["evidence_id"], "o")
    a = case_service.analyse_case(conn, settings, case["case_id"])
    ins = next(p for p in a["playbooks"] if p["playbook"] == "insider_threat")
    assert next(s for s in ins["stages"] if s["stage"] == "departure")["matched"]
    assert ins["alerts"][0]["files"] and set(ins["alerts"][0]["files"]) <= {"logon.csv", "device.csv", "file.csv",
                                                                              "email.csv", "http.csv"}
    tl = a["timeline"]
    assert tl["gaps"] == []  # silence in activity logs is not a gap
    leak = next(r for r in tl["timeline"] if r["action"] == "web_visit"
                and "wikileaks" in a["events"][[e["event_id"] for e in a["events"]].index(r["event_id"])]["source_ref"]["excerpt"])
    assert "local time, zone not stated" in leak["timestamp_display"] and "IST" not in leak["timestamp_display"]
    html = case_service.generate_report(conn, settings, case["case_id"], "o")
    assert "Visited http://wikileaks.org/upload" in html and "Left the organisation" in html


def test_decoy_case_not_flagged(tmp_path, conn, settings):
    _script("cert_extract_user").extract(CERT, "AQM1824", tmp_path / "case")
    case = db.create_case(conn, {"complaint_no": "INS-DECOY", "category": "Data Theft / Insider"}, "o")
    for f in sorted((tmp_path / "case").iterdir()):
        with open(f, "rb") as fh:
            ev = custody.store_upload(conn, settings, case_id=case["case_id"], stream=fh, original_name=f.name, actor="o")
        ingest.ingest_evidence(conn, settings, ev["evidence_id"], "o")
    ins = next(p for p in case_service.analyse_case(conn, settings, case["case_id"])["playbooks"]
               if p["playbook"] == "insider_threat")
    assert not ins["matched"]
