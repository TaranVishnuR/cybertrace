"""Phase 7 hardening: damaged or hostile evidence must be refused cleanly, never crash the server."""
import random
from pathlib import Path

import pytest

from cybertrace import custody, db, ingest
from cybertrace.adapters import UnsupportedEvidence, select_adapter, whatsapp

FX = Path(__file__).resolve().parent / "fixtures/synthetic"
SEEDS = {
    "chat": FX / "bullying/cb01/WhatsApp Chat - Anjali.txt",
    "screenshot": FX / "bullying/cb04/screenshot_1.png",
    "email": FX / "case01/email_kyc_alert.eml",
    "xlsx": FX / "case01/hdfc_statement.xlsx",
    "bank_csv": FX / "case01/sbi_statement.csv",
    "event_xml": FX / "ransomware/rw01/Security.xml",
    "pdf": FX / "suite/s03/sbi_statement.pdf",
    "cert_csv": FX / "cert_small/device.csv",
}


def _mutations(data: bytes):
    rnd = random.Random(7)
    yield "truncated-half", data[: len(data) // 2]
    yield "truncated-64", data[:64]
    yield "first-line-only", data.split(b"\n")[0] + b"\n"
    b = bytearray(data)
    for _ in range(max(1, len(b) // 50)):
        b[rnd.randrange(len(b))] = rnd.randrange(256)
    yield "bit-flips", bytes(b)
    yield "garbage-tail", data[:200] + bytes(rnd.randrange(256) for _ in range(2000))
    yield "nul-bytes", data.replace(b",", b"\x00", 20)
    yield "script-tags", data.replace(b"a", b"<script>alert(1)</script>", 3)


CASES = [(kind, name, mut) for kind, src in SEEDS.items() for name, mut in _mutations(src.read_bytes())]


@pytest.mark.parametrize("kind,name,data", CASES, ids=[f"{k}-{n}" for k, n, _ in CASES])
def test_damaged_files_are_read_or_refused_never_crash(tmp_path, kind, name, data):
    src = SEEDS[kind]
    f = tmp_path / f"x{src.suffix}"
    f.write_bytes(data)
    try:
        adapter = select_adapter(f, src.name)
        if kind == "screenshot":
            pytest.importorskip("pytesseract")
            from cybertrace.adapters import screenshot
            if screenshot.unavailable():
                pytest.skip("Tesseract not installed")
        events = adapter.parse(f, source_name=src.name)
        assert isinstance(events, list)
    except UnsupportedEvidence:
        pass  # a clear "cannot read this file" is the right answer


def test_xml_entity_expansion_is_refused(tmp_path):
    bomb = ('<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
            + "".join(f'<!ENTITY lol{i} "{"&lol" + str(i - 1) + ";" if i else "&lol;"}' * 1 + '">' for i in range(1, 10))
            + ']><Events><Event>&lol9;</Event></Events>')
    f = tmp_path / "bomb.xml"
    f.write_text(bomb, encoding="utf-8")
    from cybertrace.adapters import windows_events
    with pytest.raises(UnsupportedEvidence, match="DOCTYPE"):
        windows_events.parse(f)


def test_oversized_image_is_refused_before_decoding(tmp_path):
    from PIL import Image
    from cybertrace.adapters import screenshot
    f = tmp_path / "huge.png"
    Image.new("1", (7000, 7000)).save(f)   # 49 Mpx, tiny on disk
    with pytest.raises(UnsupportedEvidence, match="too large"):
        screenshot.parse(f)


def test_reader_crash_becomes_a_clear_refusal_and_is_audited(conn, settings, case, monkeypatch):
    chat = SEEDS["chat"]
    with open(chat, "rb") as fh:
        ev = custody.store_upload(conn, settings, case_id=case["case_id"], stream=fh,
                                  original_name=chat.name, actor="officer-1")

    def boom(*a, **k):
        raise RuntimeError("simulated reader bug")
    monkeypatch.setattr(whatsapp, "parse", boom)
    with pytest.raises(UnsupportedEvidence, match="could not be read"):
        ingest.ingest_evidence(conn, settings, ev["evidence_id"], "officer-1")
    failed = [a for a in db.list_audit(conn, case["case_id"]) if a["action"] == "INGEST_FAILED"]
    assert failed and "simulated reader bug" in str(failed[0])


def test_api_rejects_bad_officer_ids_and_oversized_fields(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    import importlib
    monkeypatch.setenv("CYBERTRACE_DATA_DIR", str(tmp_path / "data"))
    from cybertrace import routes
    importlib.reload(routes)
    from fastapi.testclient import TestClient
    with TestClient(routes.app) as client:
        ok = {"complaint_no": "NCRP-9", "category": "Online Financial Fraud"}
        assert client.post("/cases", json=ok, headers={"X-Officer-Id": "officer.7@unit-3"}).status_code == 201
        bad = client.post("/cases", json={**ok, "complaint_no": "NCRP-10"},
                          headers={"X-Officer-Id": "<script>alert(1)</script>"})
        assert bad.status_code == 400
        long = client.post("/cases", json={**ok, "complaint_no": "N" * 65})
        assert long.status_code == 422
        r = client.get("/health", headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in {k.lower() for k in r.headers}
