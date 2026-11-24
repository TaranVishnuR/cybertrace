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
