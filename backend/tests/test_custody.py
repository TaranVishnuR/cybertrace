import hashlib
import io
import os
import shutil
import stat

import pytest

from cybertrace import custody, db, ingest
from cybertrace.settings import Settings

CHAT = "30/10/2026, 7:00 pm - Bank: Your KYC expires. Update at https://evil.test/kyc\n".encode()


def upload(conn, settings, case, data=CHAT, name="chat.txt"):
    return custody.store_upload(conn, settings, case_id=case["case_id"],
                                stream=io.BytesIO(data), original_name=name, actor="officer-1")


def test_upload_records_hash_and_makes_readonly_original_and_working_copy(conn, settings, case):
    ev = upload(conn, settings, case)
    assert ev["sha256"] == hashlib.sha256(CHAT).hexdigest()
    orig, work = custody.original_file(settings, ev), custody.working_file(settings, ev)
    assert orig.read_bytes() == CHAT and work.read_bytes() == CHAT
    assert not os.stat(orig).st_mode & stat.S_IWUSR          # read-only
    assert orig.parent == settings.originals_dir and work.parent == settings.working_dir
    # recorded relative to the storage folder, so the folder can be moved
    assert ev["original_path"] == f"originals/{ev['stored_name']}"
    assert ev["working_path"] == f"working/{ev['stored_name']}"


def test_audit_log_has_full_custody_trail(conn, settings, case):
    ev = upload(conn, settings, case)
    custody.verify_evidence(conn, settings, ev["evidence_id"], actor="officer-2")
    actions = [a["action"] for a in db.list_audit(conn, case["case_id"])]
    assert actions == ["CASE_CREATED", "EVIDENCE_RECEIVED", "WORKING_COPY_CREATED",
                       "INTEGRITY_CHECK_PASSED"]


def test_tampering_with_working_copy_is_detected(conn, settings, case):
    ev = upload(conn, settings, case)
    custody.working_file(settings, ev).write_bytes(b"edited")
    result = custody.verify_evidence(conn, settings, ev["evidence_id"], actor="officer-1")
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


# ------------------------------------------------------- moving the storage folder
def _move_storage(conn, settings, tmp_path):
    """Close the database, move the whole storage folder elsewhere, reopen it there."""
    conn.close()
    new = Settings(data_dir=tmp_path / "moved" / "storage", max_upload_bytes=settings.max_upload_bytes)
    new.data_dir.parent.mkdir()
    shutil.move(str(settings.data_dir), str(new.data_dir))
    assert not settings.data_dir.exists()
    c = db.connect(new)
    db.init_db(c)
    return new, c


def _make_legacy(conn, settings, ev):
    """Rewrite a row the way older versions stored it: absolute paths."""
    conn.execute("UPDATE evidence SET original_path = ?, working_path = ? WHERE evidence_id = ?",
                 (str(settings.originals_dir / ev["stored_name"]),
                  str(settings.working_dir / ev["stored_name"]), ev["evidence_id"]))
    conn.commit()


@pytest.mark.parametrize("legacy", [False, True], ids=["relative-row", "legacy-absolute-row"])
def test_verify_and_ingest_after_storage_folder_is_moved(conn, settings, case, tmp_path, legacy):
    ev = upload(conn, settings, case)
    if legacy:
        _make_legacy(conn, settings, ev)
    new, c = _move_storage(conn, settings, tmp_path)
    try:
        ev = db.get_evidence(c, ev["evidence_id"])
        assert custody.original_file(new, ev) == new.originals_dir / ev["stored_name"]
        assert custody.working_file(new, ev) == new.working_dir / ev["stored_name"]

        result = custody.verify_evidence(c, new, ev["evidence_id"], actor="officer-1")
        assert result["ok"] is True

        out = ingest.ingest_evidence(c, new, ev["evidence_id"], "officer-1")
        assert out["events"] >= 1
        assert db.list_events(c, case["case_id"], ev["evidence_id"])
        assert db.list_audit(c, case["case_id"])[-1]["action"] == "EVENTS_EXTRACTED"
    finally:
        c.close()


def test_moved_storage_still_detects_tampering(conn, settings, case, tmp_path):
    ev = upload(conn, settings, case)
    new, c = _move_storage(conn, settings, tmp_path)
    try:
        (new.working_dir / ev["stored_name"]).write_bytes(b"edited")
        assert custody.verify_evidence(c, new, ev["evidence_id"], actor="o")["ok"] is False
        with pytest.raises(ingest.IntegrityError):
            ingest.ingest_evidence(c, new, ev["evidence_id"], "o")
    finally:
        c.close()


def _legacy_copy_elsewhere(conn, settings, ev, tmp_path, *, move: bool):
    """Put the evidence files at an old absolute location and point the row there."""
    elsewhere = Settings(data_dir=tmp_path / "elsewhere")
    for src_dir, dst_dir in ((settings.originals_dir, elsewhere.originals_dir),
                             (settings.working_dir, elsewhere.working_dir)):
        dst_dir.mkdir(parents=True)
        (shutil.move if move else shutil.copyfile)(str(src_dir / ev["stored_name"]),
                                                   str(dst_dir / ev["stored_name"]))
    _make_legacy(conn, elsewhere, ev)
    return elsewhere, db.get_evidence(conn, ev["evidence_id"])


def test_legacy_absolute_path_is_used_when_file_is_not_in_storage_folder(conn, settings, case, tmp_path):
    ev = upload(conn, settings, case)
    elsewhere, ev = _legacy_copy_elsewhere(conn, settings, ev, tmp_path, move=True)
    assert not (settings.originals_dir / ev["stored_name"]).exists()
    assert custody.original_file(settings, ev) == elsewhere.originals_dir / ev["stored_name"]
    assert custody.working_file(settings, ev) == elsewhere.working_dir / ev["stored_name"]
    assert custody.verify_evidence(conn, settings, ev["evidence_id"], actor="o")["ok"] is True


def test_storage_folder_copy_wins_over_legacy_absolute_path(conn, settings, case, tmp_path):
    ev = upload(conn, settings, case)
    elsewhere, ev = _legacy_copy_elsewhere(conn, settings, ev, tmp_path, move=False)
    # make the old copies differ, so the check can only pass if the storage-folder copies are read
    (elsewhere.working_dir / ev["stored_name"]).write_bytes(b"stale copy at the old location")
    (elsewhere.originals_dir / ev["stored_name"]).write_bytes(b"stale copy at the old location")
    assert custody.original_file(settings, ev) == settings.originals_dir / ev["stored_name"]
    assert custody.working_file(settings, ev) == settings.working_dir / ev["stored_name"]
    assert custody.verify_evidence(conn, settings, ev["evidence_id"], actor="o")["ok"] is True


def test_missing_evidence_file_fails_verification(conn, settings, case):
    ev = upload(conn, settings, case)
    _make_legacy(conn, Settings(data_dir=settings.data_dir.parent / "gone"), ev)
    (settings.working_dir / ev["stored_name"]).unlink()
    result = custody.verify_evidence(conn, settings, ev["evidence_id"], actor="o")
    assert result["ok"] is False and result["working_sha256_now"] is None
    assert result["original_sha256_now"] == ev["sha256"]  # fell back to the storage folder
    assert db.list_audit(conn, case["case_id"])[-1]["action"] == "INTEGRITY_CHECK_FAILED"
