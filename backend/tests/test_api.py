"""End-to-end API test. Needs fastapi and httpx installed (pip install -r requirements.txt)."""
import importlib

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")


def test_case_upload_verify_audit(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERTRACE_DATA_DIR", str(tmp_path / "data"))
    from cybertrace import routes
    importlib.reload(routes)  # pick up the temp data dir
    from fastapi.testclient import TestClient

    with TestClient(routes.app) as client:
        headers = {"X-Officer-Id": "officer-7"}
        r = client.post("/cases", json={"complaint_no": "NCRP-1", "category": "Online Financial Fraud"},
                        headers=headers)
        assert r.status_code == 201
        case_id = r.json()["case_id"]

        r = client.post(f"/cases/{case_id}/evidence", headers=headers,
                        files={"file": ("chat.txt", b"30/10/2026, 7:00 pm - hi\n", "text/plain")})
        assert r.status_code == 201, r.text
        evidence_id = r.json()["evidence_id"]

        r = client.post(f"/cases/{case_id}/evidence", headers=headers,
                        files={"file": ("x.png", b"not a png", "image/png")})
        assert r.status_code == 422

        assert client.post(f"/evidence/{evidence_id}/verify", headers=headers).json()["ok"] is True

        actions = [a["action"] for a in client.get(f"/cases/{case_id}/audit").json()]
        assert actions == ["CASE_CREATED", "EVIDENCE_RECEIVED", "WORKING_COPY_CREATED",
                           "INTEGRITY_CHECK_PASSED"]
        assert {a["actor"] for a in client.get(f"/cases/{case_id}/audit").json()} == {"officer-7"}


def test_ingest_and_analysis_routes(tmp_path, monkeypatch):
    from pathlib import Path
    monkeypatch.setenv("CYBERTRACE_DATA_DIR", str(tmp_path / "data"))
    from cybertrace import routes
    importlib.reload(routes)
    from fastapi.testclient import TestClient

    case_dir = Path(__file__).parent / "fixtures/synthetic/case01"
    with TestClient(routes.app) as client:
        h = {"X-Officer-Id": "officer-7"}
        case_id = client.post("/cases", headers=h, json={
            "complaint_no": "NCRP-2", "category": "Online Financial Fraud",
            "complainant_phone": "+91 90000 00001"}).json()["case_id"]
        for name in ["email_kyc_alert.eml", "WhatsApp Chat with +91 70000 12345.txt", "sbi_statement.csv"]:
            ev = client.post(f"/cases/{case_id}/evidence", headers=h,
                             files={"file": (name, (case_dir / name).read_bytes())}).json()
            r = client.post(f"/evidence/{ev['evidence_id']}/ingest", headers=h)
            assert r.status_code == 200, r.text
            assert r.json()["events"] > 0

        assert len(client.get(f"/cases/{case_id}/events").json()) == 1 + 14 + 5
        analysis = client.get(f"/cases/{case_id}/analysis").json()
        values = {l["entity_value"] for l in analysis["correlation"]["links"]}
        assert {"kyc.verify@ybl", "+917000012345", "https://sbi-kyc-verify.test/update?id=88231"} <= values
        assert analysis["timeline"]["unparsed"] == []
        assert analysis["clusters"][0]["cluster_id"] == "C1"
        sbi = next(r for r in analysis["timeline"]["timeline"]
                   if r["source"] == "sbi_statement.csv" and r["window_basis"])
        assert "19:15" in sbi["timestamp_display"] and "19:22" in sbi["timestamp_display"]

        graph = client.get(f"/cases/{case_id}/graph").json()
        assert any(n["data"]["id"] == "ent:upi:kyc.verify@ybl" for n in graph["nodes"])


def test_phase4_routes(tmp_path, monkeypatch):
    from pathlib import Path
    monkeypatch.setenv("CYBERTRACE_DATA_DIR", str(tmp_path / "data"))
    from cybertrace import routes
    importlib.reload(routes)
    from fastapi.testclient import TestClient

    case_dir = Path(__file__).parent / "fixtures/synthetic/case01"
    with TestClient(routes.app) as client:
        h = {"X-Officer-Id": "officer-4"}
        case_id = client.post("/cases", headers=h, json={"complaint_no": "MOCK-4", "category": "Online Financial Fraud"}).json()["case_id"]
        for p in sorted(case_dir.iterdir()):
            if p.name == "ground_truth.json":
                continue
            ev = client.post(f"/cases/{case_id}/evidence", headers=h, files={"file": (p.name, p.read_bytes())}).json()
            assert client.post(f"/evidence/{ev['evidence_id']}/ingest", headers=h).status_code == 200

        assert client.get("/cases").json()[0]["evidence_count"] == 5
        pb = next(p for p in client.post(f"/cases/{case_id}/playbooks/run", headers=h).json()
                  if p["playbook"] == "upi_fraud")
        assert pb["matched"] and pb["summary"]["total_loss"] == "74999.00"
        pbs = {p["playbook"]: p for p in client.get(f"/cases/{case_id}/analysis").json()["playbooks"]}
        assert pbs["upi_fraud"]["confidence"] == "high" and not pbs["insider_threat"]["matched"]

        r = client.get(f"/cases/{case_id}/report?officer=officer-q")
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
        assert "Rs 74,999.00" in r.text
        assert client.get(f"/cases/{case_id}/audit").json()[-1]["actor"] == "officer-q"

        portal = client.get("/portal")
        assert portal.status_code == 200 and "NOT A GOVERNMENT WEBSITE" in portal.text
        assert client.get("/cases/nope/report").status_code == 404
