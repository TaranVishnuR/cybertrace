"""Common event format. Mirrors the `events` table in cybertrace/db.py exactly.

Column <-> field mapping (tests/test_event_schema.py enforces it):
    entities_json   <-> entities     (list of cybertrace.entities.Entity dicts)
    source_ref_json <-> source_ref   (where in the evidence file this came from)
    attributes_json <-> attributes   (adapter-specific details: amount, subject, time_precision...)
    tz_assumed      <-> tz_assumed   (INTEGER 0/1 <-> bool)
    every other column has a field of the same name.

Fields from the old schema that are no longer stored per event:
    source_hash_sha256, source_type -> on the evidence row (sha256, mime); join on evidence_id
    source_excerpt, confidence      -> keys inside source_ref ("excerpt", "confidence")
    original_timezone               -> carried by timestamp_original's offset plus tz_assumed
    provenance                      -> source_ref
"""
from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, Field

# Suggested source_ref keys (all optional; adapters fill what applies):
#   page, line, row, char_start, char_end, bbox [x, y, w, h], excerpt, confidence
SOURCE_REF_KEYS = ("page", "line", "row", "char_start", "char_end", "bbox", "excerpt", "confidence")

_JSON_COLUMNS = {"entities": "entities_json", "source_ref": "source_ref_json",
                 "attributes": "attributes_json"}


class EvidenceEvent(BaseModel):
    event_id: str
    case_id: str
    evidence_id: str
    timestamp_utc: str | None = None        # ISO-8601 with offset, set by cybertrace.timeline
    timestamp_original: str | None = None   # exactly as written in the source
    tz_assumed: bool = False                # True when no zone was given and Asia/Kolkata was assumed
    actor: str | None = None
    action: str | None = None
    entities: list[dict[str, Any]] = Field(default_factory=list)
    source_ref: dict[str, Any] = Field(default_factory=dict)
    scenario_tag: str | None = None         # assigned by playbooks, not at ingestion
    attributes: dict[str, Any] = Field(default_factory=dict)  # adapter-specific details

    def to_row(self) -> dict[str, Any]:
        """Column -> value dict, ready for INSERT INTO events."""
        row = self.model_dump()
        for field, column in _JSON_COLUMNS.items():
            row[column] = json.dumps(row.pop(field), ensure_ascii=False, sort_keys=True)
        row["tz_assumed"] = int(row["tz_assumed"])
        return row

    @classmethod
    def from_row(cls, row: Any) -> "EvidenceEvent":
        """Build from a sqlite3.Row or dict read from the events table."""
        data = dict(row)
        for field, column in _JSON_COLUMNS.items():
            data[field] = json.loads(data.pop(column, None) or ("[]" if field == "entities" else "{}"))
        data["tz_assumed"] = bool(data["tz_assumed"])
        return cls(**data)
