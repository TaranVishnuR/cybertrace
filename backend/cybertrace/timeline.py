"""Timestamp parsing and timeline ordering (Phase 1 version).

Rules:
  * Timestamps are parsed into time-zone-aware datetimes, stored in UTC and
    shown in IST. Never sort timestamp strings.
  * A timestamp with no zone (WhatsApp exports, Indian bank statements) is
    interpreted in settings.default_tz (Asia/Kolkata) and flagged
    tz_assumed=True, so the report can say so. UTC is never invented.
  * ISO-8601 is tried first. dateutil with dayfirst=True would otherwise read
    "2026-10-05" as 10 May.
  * Unparseable timestamps are returned separately, never silently dropped.

Events that only have a date (most bank statements) are marked
time_precision="date"; they sort at 00:00 local time for now. Phase 3 adds
proper same-day handling, gap and conflict detection.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable
from zoneinfo import ZoneInfo

from dateutil import parser as dateparser

from .correlation import _get, _position, _source_of


def parse_timestamp(
    value: str | datetime | None,
    *,
    default_tz: str = "Asia/Kolkata",
    dayfirst: bool = True,
) -> tuple[datetime, bool] | None:
    """Return (aware UTC datetime, tz_assumed) or None if it cannot be parsed."""
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip()
        if not text:
            return None
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            try:
                dt = dateparser.parse(text, dayfirst=dayfirst)
            except (ValueError, OverflowError):
                return None
    assumed = dt.tzinfo is None or dt.tzinfo.utcoffset(dt) is None
    if assumed:
        dt = dt.replace(tzinfo=ZoneInfo(default_tz))
    return dt.astimezone(timezone.utc), assumed


def build_timeline(
    events: Iterable[Any],
    *,
    default_tz: str = "Asia/Kolkata",
    display_tz: str = "Asia/Kolkata",
    dayfirst: bool = True,
    timestamp_field: str = "timestamp_original",
) -> dict:
    """Order events chronologically.

    Reads each event's `timestamp_original` (falls back to `timestamp`).
    Returns {"timeline": [...], "unparsed": [...]}; each timeline entry keeps
    the original string alongside the UTC and display times.
    """
    show = ZoneInfo(display_tz)
    rows, unparsed = [], []
    for ev in events:
        raw = _get(ev, timestamp_field) or _get(ev, "timestamp")
        event_id = str(_get(ev, "event_id"))
        stored_utc = _get(ev, "timestamp_utc")
        if stored_utc:
            # Already converted at ingestion (adapters know their own date order),
            # so trust it instead of re-parsing the original string.
            utc = datetime.fromisoformat(str(stored_utc)).astimezone(timezone.utc)
            assumed = bool(_get(ev, "tz_assumed", False))
        else:
            parsed = parse_timestamp(raw, default_tz=default_tz, dayfirst=dayfirst)
            if parsed is None:
                unparsed.append({"event_id": event_id, "timestamp_original": raw,
                                 "reason": "timestamp missing or not understood"})
                continue
            utc, assumed = parsed
        attrs = _get(ev, "attributes") or {}
        precision = attrs.get("time_precision", "second") if isinstance(attrs, dict) else "second"
        fmt = "%d %b %Y (date only)" if precision == "date" else "%d %b %Y, %H:%M:%S %Z"
        rows.append({
            "event_id": event_id,
            "timestamp_utc": utc.isoformat(),
            "timestamp_display": utc.astimezone(show).strftime(fmt),
            "timestamp_original": raw if not isinstance(raw, datetime) else raw.isoformat(),
            "tz_assumed": assumed,
            "time_precision": precision,
            "evidence_id": _get(ev, "evidence_id"),
            "actor": _get(ev, "actor"),
            "action": _get(ev, "action"),
            # Ties: file name, then position in the file; the event ID (random UUID prefix) last.
            "_sort": (utc, _source_of(ev), _position(ev), event_id),
        })
    rows.sort(key=lambda r: r["_sort"])  # deterministic across runs
    for r in rows:
        del r["_sort"]
    return {"timeline": rows, "unparsed": unparsed}
