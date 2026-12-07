"""Evidence intake and chain of custody.

On upload:
  1. Check the extension is allowed AND the file content matches it (magic bytes).
  2. Stream to disk while hashing (SHA-256) and enforcing a size limit.
  3. Make the original read-only.
  4. Copy it to working/ and confirm the copy's hash matches.
  5. Record the evidence row and audit entries in one transaction.

Analysis code must only ever read the working copy (working_file()), and should call
verify_evidence() before each analysis run.

Paths are portable: new evidence rows record original_path / working_path relative to the
storage folder ("originals/<stored_name>"), and the real location is always built from the
current settings when reading, so the storage folder can be moved. Rows written by older
versions hold absolute paths; those are used only when the file is not in the storage folder.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import sqlite3
import stat
import uuid
from pathlib import Path
from typing import BinaryIO, Callable

from . import db
from .settings import Settings

CHUNK = 1024 * 1024


class UploadRejected(Exception):
    """The upload was refused; nothing was kept on disk."""


# ------------------------------------------------------------ content checks
def _is_text(head: bytes) -> bool:
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):  # UTF-16 BOM (some Windows exports)
        return True
    if b"\x00" in head:
        return False
    try:
        head.decode("utf-8")
        return True
    except UnicodeDecodeError as exc:
        # A multi-byte character may be cut at the end of the sniffed chunk.
        return exc.start >= len(head) - 3


def _magic(*prefixes: bytes) -> Callable[[bytes], bool]:
    return lambda head: head.startswith(prefixes)


# extension -> (mime, content check)
ALLOWED: dict[str, tuple[str, Callable[[bytes], bool]]] = {
    ".pdf": ("application/pdf", _magic(b"%PDF-")),
    ".png": ("image/png", _magic(b"\x89PNG\r\n\x1a\n")),
    ".jpg": ("image/jpeg", _magic(b"\xff\xd8\xff")),
    ".jpeg": ("image/jpeg", _magic(b"\xff\xd8\xff")),
    ".zip": ("application/zip", _magic(b"PK\x03\x04")),  # WhatsApp "export with media"
    ".xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", _magic(b"PK\x03\x04")),
    ".evtx": ("application/x-evtx", _magic(b"ElfFile\x00")),
    ".txt": ("text/plain", _is_text),
    ".csv": ("text/csv", _is_text),
    ".log": ("text/plain", _is_text),
    ".eml": ("message/rfc822", _is_text),
    ".json": ("application/json", _is_text),
    ".xml": ("application/xml", _is_text),  # Windows event log XML exports
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def _resolve(recorded: str, folder: Path, stored_name: str) -> Path:
    """The current storage folder always wins. Only if the file is not there, fall back to an
    absolute path recorded by an older version. Otherwise return the storage-folder path, so a
    missing file fails verification instead of being looked for anywhere else."""
    here = folder / stored_name
    if here.exists():
        return here
    legacy = Path(recorded)
    if legacy.is_absolute() and legacy.exists():
        return legacy
    return here


def original_file(settings: Settings, ev: dict) -> Path:
    """Where the read-only original of this evidence row is on disk now."""
    return _resolve(ev["original_path"], settings.originals_dir, ev["stored_name"])


def working_file(settings: Settings, ev: dict) -> Path:
    """Where the working copy of this evidence row is on disk now."""
    return _resolve(ev["working_path"], settings.working_dir, ev["stored_name"])


def _make_read_only(path: Path) -> None:
    # Works on Linux/macOS (0444) and Windows (sets the read-only attribute).
    os.chmod(path, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)


# --------------------------------------------------------------------- intake
def store_upload(
    conn: sqlite3.Connection,
    settings: Settings,
    *,
    case_id: str,
    stream: BinaryIO,
    original_name: str,
    actor: str,
) -> dict:
    if db.get_case(conn, case_id) is None:
        raise UploadRejected(f"unknown case {case_id}")

    ext = Path(original_name).suffix.lower()
    if ext not in ALLOWED:
        raise UploadRejected(f"file type '{ext or '(none)'}' is not accepted")
    mime, content_ok = ALLOWED[ext]

    evidence_id = str(uuid.uuid4())
    stored_name = f"{evidence_id}{ext}"
    tmp_path = settings.originals_dir / f".{stored_name}.part"
    original_path = settings.originals_dir / stored_name
    working_path = settings.working_dir / stored_name

    h = hashlib.sha256()
    size = 0
    try:
        with open(tmp_path, "xb") as out:
            first = True
            while chunk := stream.read(CHUNK):
                if first:
                    if not content_ok(chunk[:4096]):
                        raise UploadRejected(f"content does not look like a {ext} file")
                    first = False
                size += len(chunk)
                if size > settings.max_upload_bytes:
                    raise UploadRejected(
                        f"file exceeds the {settings.max_upload_bytes // (1024 * 1024)} MB limit"
                    )
                h.update(chunk)
                out.write(chunk)
        if size == 0:
            raise UploadRejected("file is empty")
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

    digest = h.hexdigest()
    os.replace(tmp_path, original_path)
    _make_read_only(original_path)

    shutil.copyfile(original_path, working_path)
    copy_digest = sha256_file(working_path)
    if copy_digest != digest:  # should never happen; refuse to continue if it does
        working_path.unlink(missing_ok=True)
        raise RuntimeError("working copy hash mismatch")

    received_at = db.utcnow_iso()
    try:
        conn.execute(
            "INSERT INTO evidence (evidence_id, case_id, original_name, stored_name, mime, size_bytes,"
            " sha256, received_at, received_by, original_path, working_path)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (evidence_id, case_id, original_name, stored_name, mime, size, digest,
             received_at, actor, f"originals/{stored_name}", f"working/{stored_name}"),
        )
        db.log_audit(conn, actor=actor, action="EVIDENCE_RECEIVED", case_id=case_id,
                     evidence_id=evidence_id, sha256_after=digest,
                     detail={"original_name": original_name, "size_bytes": size, "mime": mime},
                     commit=False)
        db.log_audit(conn, actor=actor, action="WORKING_COPY_CREATED", case_id=case_id,
                     evidence_id=evidence_id, sha256_before=digest, sha256_after=copy_digest,
                     commit=False)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return db.get_evidence(conn, evidence_id)  # type: ignore[return-value]


def verify_evidence(conn: sqlite3.Connection, settings: Settings, evidence_id: str, actor: str) -> dict:
    """Re-hash the original and the working copy and log the result."""
    ev = db.get_evidence(conn, evidence_id)
    if ev is None:
        raise KeyError(evidence_id)

    def _hash(p: Path) -> str | None:
        return sha256_file(p) if p.exists() else None

    original_now = _hash(original_file(settings, ev))
    working_now = _hash(working_file(settings, ev))
    ok = original_now == ev["sha256"] and working_now == ev["sha256"]
    db.log_audit(
        conn, actor=actor, action="INTEGRITY_CHECK_PASSED" if ok else "INTEGRITY_CHECK_FAILED",
        case_id=ev["case_id"], evidence_id=evidence_id,
        sha256_before=ev["sha256"], sha256_after=original_now,
        detail={"working_copy_sha256": working_now},
    )
    return {
        "evidence_id": evidence_id,
        "ok": ok,
        "recorded_sha256": ev["sha256"],
        "original_sha256_now": original_now,
        "working_sha256_now": working_now,
    }
