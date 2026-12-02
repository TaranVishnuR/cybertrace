"""Turn one stored evidence file into events in the database.

Steps, all recorded in the audit log:
  1. Re-check the evidence hash (refuse to parse if it changed).
  2. Pick an adapter and parse the WORKING copy, never the original.
  3. For every draft event: convert the time to UTC (flagging assumed IST),
     run the general entity extractor on its text, and merge in the
     adapter's own entities.
  4. Replace this evidence file's previous events in one transaction, so
     re-running ingestion is safe.

Event IDs are "<evidence_id>:<00001>", so they stay the same between runs.
"""
from __future__ import annotations

import json
import sqlite3
from collections import Counter
from pathlib import Path

from . import custody, db
from .adapters import UnsupportedEvidence, select_adapter
from .entities import extract_entities, normalize_value
from .settings import Settings
from .timeline import parse_timestamp


class IntegrityError(Exception):
    """The evidence no longer matches its recorded hash."""


def _merge_entities(text: str, extra: list[dict]) -> list[dict]:
    merged, seen = [], set()
    for e in extract_entities(text):
        merged.append({**e.to_dict(), "field": "text"})
        seen.add((e.type, e.value))
    for e in extra:
        value = normalize_value(e["type"], str(e["value"]))
        if (e["type"], value) in seen and e.get("field") != "actor":
            continue
        merged.append({**e, "value": value})
        seen.add((e["type"], value))
    return merged


def ingest_evidence(conn: sqlite3.Connection, settings: Settings, evidence_id: str, actor: str) -> dict:
    ev = db.get_evidence(conn, evidence_id)
    if ev is None:
        raise KeyError(evidence_id)

    check = custody.verify_evidence(conn, evidence_id, actor)
    if not check["ok"]:
        raise IntegrityError("evidence hash does not match the recorded value; not parsing it")

    try:
        adapter = select_adapter(Path(ev["working_path"]), ev["original_name"])
    except UnsupportedEvidence as exc:
        db.log_audit(conn, actor=actor, action="INGEST_SKIPPED", case_id=ev["case_id"],
                     evidence_id=evidence_id, detail={"reason": str(exc)})
        raise

    try:
        drafts = adapter.parse(Path(ev["working_path"]), source_name=ev["original_name"])
    except Exception as exc:
        # A reader must never crash the server on a bad file: record what happened and report it as
        # "cannot read this file" (HTTP 422), with the technical reason kept in the audit log.
        reason = str(exc) if isinstance(exc, UnsupportedEvidence) else f"{type(exc).__name__}: {exc}"
        db.log_audit(conn, actor=actor, action="INGEST_FAILED", case_id=ev["case_id"],
                     evidence_id=evidence_id, detail={"adapter": adapter.NAME, "reason": reason[:500]})
        if isinstance(exc, UnsupportedEvidence):
            raise
        raise UnsupportedEvidence(f"{ev['original_name']} could not be read by the {adapter.NAME} reader "
                                  f"({type(exc).__name__}); the file may be damaged") from exc

    rows, actions, assumed = [], Counter(), 0
    for n, d in enumerate(drafts, start=1):
        parsed = parse_timestamp(d.timestamp, default_tz=settings.default_tz) if d.timestamp else None
        utc, tz_assumed = (parsed if parsed else (None, False))
        assumed += bool(tz_assumed)
        actions[d.action] += 1
        source_ref = {
            "evidence_id": evidence_id,
            "source_name": ev["original_name"],
            "sha256": ev["sha256"],
            "adapter": adapter.NAME,
            "adapter_version": adapter.VERSION,
            **d.locator,
            "excerpt": d.text,
        }
        attributes = {**d.attributes, "time_precision": d.time_precision}
        rows.append({
            "event_id": f"{evidence_id}:{n:05d}",
            "case_id": ev["case_id"],
            "evidence_id": evidence_id,
            "timestamp_utc": utc.isoformat() if utc else None,
            "timestamp_original": d.timestamp_original,
            "tz_assumed": int(tz_assumed),
            "actor": d.actor,
            "action": d.action,
            "entities_json": json.dumps(_merge_entities(d.text, d.extra_entities), ensure_ascii=False),
            "source_ref_json": json.dumps(source_ref, ensure_ascii=False, default=str),
            "scenario_tag": None,
            "attributes_json": json.dumps(attributes, ensure_ascii=False, default=str),
        })

    try:
        replaced = db.replace_events(conn, evidence_id, rows)
        db.log_audit(conn, actor=actor, action="EVENTS_EXTRACTED", case_id=ev["case_id"],
                     evidence_id=evidence_id, sha256_before=ev["sha256"], sha256_after=ev["sha256"],
                     detail={"adapter": adapter.NAME, "adapter_version": adapter.VERSION,
                             "events": len(rows), "replaced_previous": replaced,
                             "actions": dict(actions), "tz_assumed_events": assumed},
                     commit=False)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return {"evidence_id": evidence_id, "adapter": adapter.NAME, "events": len(rows),
            "replaced_previous": replaced, "actions": dict(actions), "tz_assumed_events": assumed}
