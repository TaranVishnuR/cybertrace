"""SQLite persistence for cases, evidence, the audit log and events.

Uses the standard-library sqlite3 module, so there are no extra dependencies.
The audit log is append-only: the code never updates or deletes its rows.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from .settings import Settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    case_id            TEXT PRIMARY KEY,
    ncrp_complaint_no  TEXT UNIQUE NOT NULL,
    category           TEXT NOT NULL,
    complainant_name   TEXT,
    description        TEXT,
    incident_date      TEXT,
    complaint_json     TEXT NOT NULL,   -- full mock-NCRP intake, as received
    created_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id    TEXT PRIMARY KEY,
    case_id        TEXT NOT NULL REFERENCES cases(case_id),
    original_name  TEXT NOT NULL,
    stored_name    TEXT NOT NULL,
    mime           TEXT NOT NULL,
    size_bytes     INTEGER NOT NULL,
    sha256         TEXT NOT NULL,
    received_at    TEXT NOT NULL,
    received_by    TEXT NOT NULL,
    original_path  TEXT NOT NULL,
    working_path   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    audit_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    at             TEXT NOT NULL,
    actor          TEXT NOT NULL,
    action         TEXT NOT NULL,
    case_id        TEXT,
    evidence_id    TEXT,
    sha256_before  TEXT,
    sha256_after   TEXT,
    detail         TEXT
);

CREATE TABLE IF NOT EXISTS events (
    event_id            TEXT PRIMARY KEY,
    case_id             TEXT NOT NULL REFERENCES cases(case_id),
    evidence_id         TEXT NOT NULL REFERENCES evidence(evidence_id),
    timestamp_utc       TEXT,
    timestamp_original  TEXT,
    tz_assumed          INTEGER NOT NULL DEFAULT 0,
    actor               TEXT,
    action              TEXT,
    entities_json       TEXT NOT NULL DEFAULT '[]',
    source_ref_json     TEXT NOT NULL DEFAULT '{}',
    scenario_tag        TEXT,          -- nullable: assigned by playbooks, not at ingestion
    attributes_json     TEXT NOT NULL DEFAULT '{}'   -- adapter-specific details (amount, subject...)
);

CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_id);
CREATE INDEX IF NOT EXISTS idx_audit_case ON audit_log(case_id);
CREATE INDEX IF NOT EXISTS idx_events_case ON events(case_id);
"""


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(settings: Settings) -> sqlite3.Connection:
    conn = sqlite3.connect(settings.db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    _migrate(conn)
    conn.commit()


def _migrate(conn: sqlite3.Connection) -> None:
    """Bring databases created by older versions up to date."""
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(events)")}
    if "attributes_json" not in cols:  # added in Phase 2
        conn.execute("ALTER TABLE events ADD COLUMN attributes_json TEXT NOT NULL DEFAULT '{}'")


# ---------------------------------------------------------------- audit log
def log_audit(
    conn: sqlite3.Connection,
    *,
    actor: str,
    action: str,
    case_id: str | None = None,
    evidence_id: str | None = None,
    sha256_before: str | None = None,
    sha256_after: str | None = None,
    detail: dict[str, Any] | str | None = None,
    commit: bool = True,
) -> None:
    if isinstance(detail, dict):
        detail = json.dumps(detail, ensure_ascii=False, sort_keys=True)
    conn.execute(
        "INSERT INTO audit_log (at, actor, action, case_id, evidence_id, sha256_before, sha256_after, detail)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (utcnow_iso(), actor, action, case_id, evidence_id, sha256_before, sha256_after, detail),
    )
    if commit:
        conn.commit()


def list_audit(conn: sqlite3.Connection, case_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM audit_log WHERE case_id = ? ORDER BY audit_id", (case_id,)
    ).fetchall()
    return [dict(r) for r in rows]


# -------------------------------------------------------------------- cases
def create_case(conn: sqlite3.Connection, complaint: dict[str, Any], actor: str) -> dict:
    """Create a case from a mock NCRP complaint intake.

    Required keys: complaint_no, category. Everything else is stored as received.
    """
    for key in ("complaint_no", "category"):
        if not complaint.get(key):
            raise ValueError(f"complaint is missing '{key}'")
    case_id = str(uuid.uuid4())
    now = utcnow_iso()
    try:
        conn.execute(
            "INSERT INTO cases (case_id, ncrp_complaint_no, category, complainant_name, description,"
            " incident_date, complaint_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                case_id,
                complaint["complaint_no"],
                complaint["category"],
                complaint.get("complainant_name"),
                complaint.get("description"),
                complaint.get("incident_date"),
                json.dumps(complaint, ensure_ascii=False, sort_keys=True),
                now,
            ),
        )
    except sqlite3.IntegrityError as exc:
        raise ValueError(f"complaint {complaint['complaint_no']} already has a case") from exc
    log_audit(
        conn,
        actor=actor,
        action="CASE_CREATED",
        case_id=case_id,
        detail={"complaint_no": complaint["complaint_no"], "category": complaint["category"]},
        commit=False,
    )
    conn.commit()
    return get_case(conn, case_id)  # type: ignore[return-value]


def list_cases(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "SELECT c.case_id, c.ncrp_complaint_no, c.category, c.created_at, COUNT(e.evidence_id) AS evidence_count"
        " FROM cases c LEFT JOIN evidence e ON e.case_id = c.case_id"
        " GROUP BY c.case_id ORDER BY c.created_at DESC, c.ncrp_complaint_no").fetchall()
    return [dict(r) for r in rows]


def get_case(conn: sqlite3.Connection, case_id: str) -> dict | None:
    row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
    return dict(row) if row else None


# ----------------------------------------------------------------- evidence
def get_evidence(conn: sqlite3.Connection, evidence_id: str) -> dict | None:
    row = conn.execute("SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id,)).fetchone()
    return dict(row) if row else None


def list_evidence(conn: sqlite3.Connection, case_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM evidence WHERE case_id = ? ORDER BY received_at", (case_id,)
    ).fetchall()
    return [dict(r) for r in rows]


# ------------------------------------------------------------------- events
EVENT_COLUMNS = ("event_id", "case_id", "evidence_id", "timestamp_utc", "timestamp_original",
                 "tz_assumed", "actor", "action", "entities_json", "source_ref_json",
                 "scenario_tag", "attributes_json")


def replace_events(conn: sqlite3.Connection, evidence_id: str, rows: list[dict]) -> int:
    """Replace all events of one evidence file. Does not commit. Returns how many were replaced."""
    old = conn.execute("DELETE FROM events WHERE evidence_id = ?", (evidence_id,)).rowcount
    conn.executemany(
        f"INSERT INTO events ({', '.join(EVENT_COLUMNS)}) VALUES ({', '.join('?' * len(EVENT_COLUMNS))})",
        [tuple(r[c] for c in EVENT_COLUMNS) for r in rows],
    )
    return old


def _decode_event(row: sqlite3.Row) -> dict:
    d = dict(row)
    d["tz_assumed"] = bool(d["tz_assumed"])
    d["entities"] = json.loads(d.pop("entities_json") or "[]")
    d["source_ref"] = json.loads(d.pop("source_ref_json") or "{}")
    d["attributes"] = json.loads(d.pop("attributes_json") or "{}")
    return d


def list_events(conn: sqlite3.Connection, case_id: str, evidence_id: str | None = None) -> list[dict]:
    sql = "SELECT * FROM events WHERE case_id = ?"
    args: list = [case_id]
    if evidence_id:
        sql += " AND evidence_id = ?"
        args.append(evidence_id)
    sql += " ORDER BY timestamp_utc IS NULL, timestamp_utc, event_id"
    return [_decode_event(r) for r in conn.execute(sql, args).fetchall()]
