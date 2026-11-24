import hashlib
import io
import os
import stat
from pathlib import Path

import pytest

from cybertrace import custody, db

CHAT = "30/10/2026, 7:00 pm - Bank: Your KYC expires. Update at https://evil.test/kyc\n".encode()


def upload(conn, settings, case, data=CHAT, name="chat.txt"):
    return custody.store_upload(conn, settings, case_id=case["case_id"],
                                stream=io.BytesIO(data), original_name=name, actor="officer-1")


def test_upload_records_hash_and_makes_readonly_original_and_working_copy(conn, settings, case):
    ev = upload(conn, settings, case)
    assert ev["sha256"] == hashlib.sha256(CHAT).hexdigest()
    orig, work = Path(ev["original_path"]), Path(ev["working_path"])
    assert orig.read_bytes() == CHAT and work.read_bytes() == CHAT
    assert not os.stat(orig).st_mode & stat.S_IWUSR          # read-only
    assert orig.parent == settings.originals_dir and work.parent == settings.working_dir


def test_audit_log_has_full_custody_trail(conn, settings, case):
    ev = upload(conn, settings, case)
    custody.verify_evidence(conn, ev["evidence_id"], actor="officer-2")
    actions = [a["action"] for a in db.list_audit(conn, case["case_id"])]
    assert actions == ["CASE_CREATED", "EVIDENCE_RECEIVED", "WORKING_COPY_CREATED",
                       "INTEGRITY_CHECK_PASSED"]


def test_tampering_with_working_copy_is_detected(conn, settings, case):
    ev = upload(conn, settings, case)
    Path(ev["working_path"]).write_bytes(b"edited")
    result = custody.verify_evidence(conn, ev["evidence_id"], actor="officer-1")
    assert result["ok"] is False
    assert db.list_audit(conn, case["case_id"])[-1]["action"] == "INTEGRITY_CHECK_FAILED"


@pytest.mark.parametrize("data,name,msg", [
    (b"MZ\x90\x00binary", "photo.png", "does not look like"),
    (b"%PDF-1.7 ...", "virus.exe", "not accepted"),
    (b"", "empty.txt", "empty"),
    (b"\x00\x01\x02binary", "chat.txt", "does not look like"),
])
def test_bad_uploads_rejected_and_leave_nothing_behind(conn, settings, case, data, name, msg):
    with pytest.raises(custody.UploadRejected, match=msg):
        upload(conn, settings, case, data=data, name=name)
    assert list(settings.originals_dir.iterdir()) == []
    assert db.list_evidence(conn, case["case_id"]) == []


def test_size_limit(conn, settings, case):
    with pytest.raises(custody.UploadRejected, match="limit"):
        upload(conn, settings, case, data=b"a" * (settings.max_upload_bytes + 1))
    assert list(settings.originals_dir.iterdir()) == []


def test_unknown_case_rejected(conn, settings):
    with pytest.raises(custody.UploadRejected, match="unknown case"):
        custody.store_upload(conn, settings, case_id="nope", stream=io.BytesIO(CHAT),
                             original_name="chat.txt", actor="x")


def test_duplicate_complaint_rejected(conn, case):
    with pytest.raises(ValueError, match="already has a case"):
        db.create_case(conn, {"complaint_no": "NCRP-2026-000123", "category": "x"}, actor="x")


def test_valid_pdf_and_png_accepted(conn, settings, case):
    assert upload(conn, settings, case, data=b"%PDF-1.7\n...", name="statement.pdf")["mime"] == "application/pdf"
    assert upload(conn, settings, case, data=b"\x89PNG\r\n\x1a\n....", name="s.PNG")["mime"] == "image/png"
