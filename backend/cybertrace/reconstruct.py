"""Incident timeline reconstruction (Phase 3).

On top of the plain chronological order from timeline.py this adds:

1. TIME WINDOWS for date-only events (most bank statement rows).
   A row dated 30 Oct is narrowed using timed evidence from OTHER files on
   the same day:
     * not before: the earliest timed mention of the same payee identifier
       (UPI ID, account, UPI reference, phone): you cannot pay a UPI ID
       before you have been given it;
     * not after: the earliest later timed mention of the same amount
       (e.g. "Rs 49,999 got debited!!").
   Every bound cites the event it came from. These are inferences, labelled
   as such; with no anchors the window is the whole day.

2. GAPS: unusually long silences inside one source: longer than gap_factor
   times that source's median spacing (and at least min_gap_minutes), and
   RARE in that source. A gap is routine, not flagged, when at least
   ROUTINE_SIMILAR_GAPS other gaps in the same file are nearly as long
   (>= 80%): nights and weekends in work logs or multi-day chats. In very
   short logs (fewer than about four weekends) weekends can still be flagged.
   A silence that runs across local midnight is also routine when the same
   file has at least one other such overnight silence (each under 48 h): a
   chat that pauses every night (harassment over several days) is normal,
   while a single overnight hole in a short conversation, or a missing week,
   is still shown.

3. CONFLICTS, i.e. evidence that disagrees with itself or with other evidence:
     * out_of_order: a file's own entries go backwards in time
       (edited, merged or tampered export)
     * email_date_after_received / email_sent_long_before_received
     * transaction_date_mismatch: same UPI reference, different dates
     * timezone_mismatch: identical message text in two files, offset by a
       whole number of half-hours (e.g. +5:30 suggests one export is UTC).
       Because a forwarded copy cannot exist before the original, the file
       showing the copy EARLIER is the one whose clock is behind: its timed
       events are shifted for analysis (labelled "clock corrected"; the
       original timestamps are kept).
     * future_timestamp: event dated after the evidence was received

Times are UTC internally and displayed in IST.
"""
from __future__ import annotations

import re
import statistics
from collections import defaultdict
from itertools import combinations
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Iterable
from zoneinfo import ZoneInfo

from .correlation import _get, _position, _source_of
from .timeline import parse_timestamp

PAYEE_TYPES = ("upi", "account", "upi_ref", "phone")
ROUTINE_SIMILAR_GAPS = 3
OVERNIGHT_MAX_HOURS = 48  # longer silences (a missing week) are always judged
# Silence in an activity log only means a device was not used; gaps are judged in conversations.
NO_GAP_PLATFORMS = {"cert_logs", "windows_events"}
NUMBER_RE = re.compile(r"(?<![\w.])\d[\d,]*(?:\.\d{1,2})?(?![\w]|\.\d)")


# ------------------------------------------------------------------ helpers
def _utc(ev: Any) -> datetime | None:
    v = _get(ev, "timestamp_utc")
    if v:
        return datetime.fromisoformat(str(v)).astimezone(timezone.utc)
    parsed = parse_timestamp(_get(ev, "timestamp_original"))
    return parsed[0] if parsed else None


def _attrs(ev: Any) -> dict:
    a = _get(ev, "attributes") or {}
    return a if isinstance(a, dict) else {}


def _precision(ev: Any) -> str:
    return _attrs(ev).get("time_precision", "second")


def _text(ev: Any) -> str:
    ref = _get(ev, "source_ref") or {}
    return str(_get(ev, "text") or (ref.get("excerpt") if isinstance(ref, dict) else "") or "")


def _entities(ev: Any) -> set[tuple[str, str]]:
    return {(str(_get(e, "type")), str(_get(e, "value"))) for e in (_get(ev, "entities") or [])}


def mentions_amount(text: str, amount: Decimal) -> bool:
    """True if text contains the amount as a number: 49,999 / 49999 / 1,25,000.00 ..."""
    if amount < 100:
        return False  # small amounts match too many unrelated numbers
    for tok in NUMBER_RE.findall(text):
        try:
            if Decimal(tok.replace(",", "")) == amount:
                return True
        except InvalidOperation:
            continue
    return False


def _fmt(dt: datetime, tz: ZoneInfo, with_date: bool = True) -> str:
    return dt.astimezone(tz).strftime("%d %b %Y, %H:%M %Z" if with_date else "%H:%M")


# ------------------------------------------------------------------ windows
def _window_for(ev: Any, timed: list[tuple[datetime, Any]], tz: ZoneInfo) -> dict:
    start = _utc(ev)
    local = start.astimezone(tz)
    day_start = datetime(local.year, local.month, local.day, tzinfo=tz).astimezone(timezone.utc)
    day_end = day_start + timedelta(days=1)
    src = _source_of(ev)
    same_day = [(t, o) for t, o in timed if day_start <= t < day_end and _source_of(o) != src]

    payees = {(t, v) for t, v in _entities(ev) if t in PAYEE_TYPES}
    basis, lower, upper = [], None, None
    for t, other in same_day:  # timed is sorted, so the first hit is the earliest
        shared = payees & _entities(other)
        if shared:
            lower = t
            et, ev_val = sorted(shared)[0]
            basis.append({"bound": "not_before", "event_id": str(_get(other, "event_id")),
                          "at_utc": t.isoformat(),
                          "reason": f"{et} '{ev_val}' first appears in {_source_of(other)} at {_fmt(t, tz, False)}"})
            break

    amount = None
    try:
        amount = Decimal(str(_attrs(ev).get("amount"))) if _attrs(ev).get("amount") else None
    except InvalidOperation:
        pass
    if amount is not None:
        for t, other in same_day:
            if mentions_amount(_text(other), amount):
                if lower is not None and t < lower:
                    continue  # mentioned before the payee was known, e.g. "my share was 850"
                upper = t
                basis.append({"bound": "not_after", "event_id": str(_get(other, "event_id")),
                              "at_utc": t.isoformat(),
                              "reason": f"amount {amount:,.2f} is mentioned in {_source_of(other)} "
                                        f"at {_fmt(t, tz, False)}"})
                break

    w_start, w_end = (lower or day_start), (upper or day_end)
    if basis:
        display = f"between {_fmt(w_start, tz, False) if lower else '00:00'} and " \
                  f"{_fmt(w_end, tz, False) if upper else '24:00'} on {local.strftime('%d %b %Y')} (inferred)"
    else:
        display = f"some time on {local.strftime('%d %b %Y')} (date only)"
    return {"window_start_utc": w_start.isoformat(), "window_end_utc": w_end.isoformat(),
            "window_display": display, "window_basis": basis}


# -------------------------------------------------------------------- gaps
def find_gaps(timed_by_source: dict[str, list[tuple[datetime, Any]]], *, gap_factor: float = 10.0,
              min_gap_minutes: float = 30.0, min_gap_few_events_hours: float = 6.0,
              tz: ZoneInfo | None = None) -> list[dict]:
    tz = tz or ZoneInfo("Asia/Kolkata")
    gaps = []
    for src, items in timed_by_source.items():
        if len(items) < 2:
            continue
        deltas = [(b[0] - a[0]).total_seconds() / 60 for a, b in zip(items, items[1:])]
        positive = [d for d in deltas if d > 0]
        if len(positive) >= 5:
            threshold = max(gap_factor * statistics.median(positive), min_gap_minutes)
        else:
            threshold = min_gap_few_events_hours * 60
        overnight = lambda a, b: (a.astimezone(tz).date() != b.astimezone(tz).date()
                                  and (b - a) < timedelta(hours=OVERNIGHT_MAX_HOURS))
        nights = sum(1 for (a, _), (b, _), d in zip(items, items[1:], deltas) if d > threshold and overnight(a, b))
        for (t1, e1), (t2, e2), d in zip(items, items[1:], deltas):
            if overnight(t1, t2) and nights >= 2:
                continue
            if d > threshold and sum(1 for o in deltas if o >= 0.8 * d) - 1 < ROUTINE_SIMILAR_GAPS:
                gaps.append({
                    "source": src, "after_event_id": str(_get(e1, "event_id")),
                    "before_event_id": str(_get(e2, "event_id")),
                    "start_utc": t1.isoformat(), "end_utc": t2.isoformat(),
                    "duration_minutes": round(d, 1), "threshold_minutes": round(threshold, 1),
                    "reason": f"No entries in {src} for {d / 60:.1f} h; usual spacing there is "
                              f"{threshold / gap_factor if len(positive) >= 5 else threshold:.0f} min"
                              f"{'' if len(positive) >= 5 else ' or less (few entries)'}",
                })
    return gaps


# --------------------------------------------------------------- conflicts
def find_conflicts(events: list, timed: list[tuple[datetime, Any]], tz: ZoneInfo, *,
                   received_at: dict[str, str] | None = None, tolerance_minutes: float = 5.0) -> list[dict]:
    tol = timedelta(minutes=tolerance_minutes)
    out: list[dict] = []

    # out_of_order: file order vs time order, per source (line or row order)
    by_src = defaultdict(list)
    for ev in events:
        ref = _get(ev, "source_ref") or {}
        pos = ref.get("line_start") or ref.get("row") if isinstance(ref, dict) else None
        t = _utc(ev)
        if pos is not None and t is not None:
            by_src[_source_of(ev)].append((pos, t, ev))
    def _backwards(a: tuple, b: tuple) -> bool:
        (_, t1, e1), (_, t2, e2) = a, b
        if _precision(e1) == "date" or _precision(e2) == "date":
            return t2.astimezone(tz).date() < t1.astimezone(tz).date()  # day level only
        return t2 < t1  # same device clock within one file: no tolerance needed

    for src, items in by_src.items():
        items.sort(key=lambda x: x[0])
        pairs = list(zip(items, items[1:]))
        # Some banks list newest first: judge order against the file's main direction.
        if sum(_backwards(a, b) for a, b in pairs) > sum(_backwards(b, a) for a, b in pairs):
            pairs = [(b, a) for a, b in pairs]
        for (p1, t1, e1), (p2, t2, e2) in pairs:
            if _backwards((p1, t1, e1), (p2, t2, e2)):
                out.append({"type": "out_of_order", "severity": "warning",
                            "event_ids": [str(_get(e1, "event_id")), str(_get(e2, "event_id"))],
                            "reason": f"In {src}, entry at position {p2} ({_fmt(t2, tz)}) is earlier than "
                                      f"the entry before it at position {p1} ({_fmt(t1, tz)}); the file may "
                                      f"have been edited or merged"})

    # e-mail Date header vs Received hops
    for ev in events:
        hops = [h.get("time_utc") for h in _attrs(ev).get("received_hops", []) or [] if h.get("time_utc")]
        sent = _utc(ev) if _get(ev, "action") == "email_received" else None
        if not hops or sent is None:
            continue
        hop_times = sorted(datetime.fromisoformat(h).astimezone(timezone.utc) for h in hops)
        if sent > hop_times[-1] + tol:
            out.append({"type": "email_date_after_received", "severity": "warning",
                        "event_ids": [str(_get(ev, "event_id"))],
                        "reason": f"Date header ({_fmt(sent, tz)}) is after the last server receipt "
                                  f"({_fmt(hop_times[-1], tz)}); the Date may be forged or the sender's clock wrong"})
        elif sent < hop_times[0] - timedelta(hours=24):
            out.append({"type": "email_sent_long_before_received", "severity": "info",
                        "event_ids": [str(_get(ev, "event_id"))],
                        "reason": f"Date header ({_fmt(sent, tz)}) is more than a day before the first server "
                                  f"receipt ({_fmt(hop_times[0], tz)}); delayed or backdated"})

    # same UPI reference with different dates in different files
    by_ref = defaultdict(list)
    for ev in events:
        for t, v in _entities(ev):
            if t == "upi_ref":
                by_ref[v].append(ev)
    for ref, evs in by_ref.items():
        srcs = {_source_of(e) for e in evs}
        days = {(_utc(e).astimezone(tz).date()) for e in evs if _utc(e)}
        if len(srcs) > 1 and len(days) > 1:
            out.append({"type": "transaction_date_mismatch", "severity": "warning",
                        "event_ids": sorted(str(_get(e, "event_id")) for e in evs),
                        "reason": f"UPI reference {ref} has different dates in {', '.join(sorted(srcs))}: "
                                  f"{', '.join(d.strftime('%d %b %Y') for d in sorted(days))}"})

    # dated after the evidence was received
    for ev in events:
        rec = (received_at or {}).get(str(_get(ev, "evidence_id")))
        t = _utc(ev)
        if rec and t and t > datetime.fromisoformat(rec).astimezone(timezone.utc) + tol:
            out.append({"type": "future_timestamp", "severity": "warning",
                        "event_ids": [str(_get(ev, "event_id"))],
                        "reason": f"Event time {_fmt(t, tz)} is after the evidence file was received; "
                                  f"wrong device clock or time zone"})
    return out


# ------------------------------------------------------------ clock offsets
def detect_clock_offsets(events: list, tz: ZoneInfo) -> tuple[dict[str, timedelta], list[dict]]:
    """Find files whose clock is off by whole half-hours, using messages that
    appear in two files (forwarded copies). Returns ({source: correction}, conflicts)."""
    by_text = defaultdict(list)
    for ev in events:
        t = _utc(ev)
        if t is None or _precision(ev) == "date" or _get(ev, "action") != "message":
            continue
        txt = " ".join(_text(ev).split()).casefold()
        if len(txt) >= 25:
            by_text[txt].append((t, ev))
    corrections: dict[str, timedelta] = {}
    conflicts = []
    seen = set()
    for items in by_text.values():
        items.sort(key=lambda x: x[0])
        for (t1, e1), (t2, e2) in combinations(items, 2):
            s1, s2 = _source_of(e1), _source_of(e2)
            if s1 == s2 or (s1, s2) in seen:
                continue
            diff = (t2 - t1).total_seconds() / 60
            half_hours = round(diff / 30)
            if half_hours < 1 or abs(diff - half_hours * 30) > 2:
                continue
            seen.add((s1, s2))
            # Which one is the copy? The original is the earlier message in a file where
            # someone else sent it; a forward cannot precede its original. The file that
            # shows the message earlier (t1) is therefore the one whose clock is behind.
            behind = s1
            delta = timedelta(minutes=half_hours * 30)
            corrections.setdefault(behind, delta)
            h, m = divmod(half_hours * 30, 60)
            conflicts.append({
                "type": "timezone_mismatch", "severity": "warning",
                "event_ids": [str(_get(e1, "event_id")), str(_get(e2, "event_id"))],
                "correction": {"source": behind, "minutes": half_hours * 30},
                "reason": f"The same message appears in {s1} and {s2} {diff / 60:.1f} h apart. A forwarded copy "
                          f"cannot precede the original, so {behind}'s clock looks {h}:{m:02d} h behind "
                          f"(e.g. exported in UTC); its times are corrected by +{h}:{m:02d} for analysis"})
    return corrections, conflicts


def _apply_corrections(events: list, corrections: dict[str, timedelta]) -> list:
    if not corrections:
        return events
    out = []
    for ev in events:
        delta = corrections.get(_source_of(ev))
        t = _utc(ev)
        if delta and t is not None and _precision(ev) != "date" and isinstance(ev, dict):
            ev = {**ev, "timestamp_utc": (t + delta).isoformat(),
                  "attributes": {**_attrs(ev), "clock_correction_minutes": int(delta.total_seconds() // 60)}}
        out.append(ev)
    return out


# --------------------------------------------------------------------- main
def reconstruct_timeline(
    events: Iterable[Any],
    *,
    display_tz: str = "Asia/Kolkata",
    received_at: dict[str, str] | None = None,
    gap_factor: float = 10.0,
    min_gap_minutes: float = 30.0,
    tolerance_minutes: float = 5.0,
) -> dict:
    """Return {"timeline", "gaps", "conflicts", "unparsed"}."""
    tz = ZoneInfo(display_tz)
    events = list(events)
    unparsed = [{"event_id": str(_get(e, "event_id")), "timestamp_original": _get(e, "timestamp_original"),
                 "reason": "timestamp missing or not understood"} for e in events if _utc(e) is None]
    dated = [e for e in events if _utc(e) is not None]
    corrections, tz_conflicts = detect_clock_offsets(dated, tz)
    dated = _apply_corrections(dated, corrections)
    timed = sorted(((_utc(e), e) for e in dated if _precision(e) != "date"),
                   key=lambda x: (x[0], _source_of(x[1]), _position(x[1]), str(_get(x[1], "event_id"))))

    rows, conflicts = [], list(tz_conflicts)
    for ev in dated:
        t = _utc(ev)
        precision = _precision(ev)
        row = {
            "event_id": str(_get(ev, "event_id")),
            "evidence_id": _get(ev, "evidence_id"),
            "source": _source_of(ev),
            "actor": _get(ev, "actor"),
            "action": _get(ev, "action"),
            "timestamp_utc": t.isoformat(),
            "timestamp_original": _get(ev, "timestamp_original"),
            "tz_assumed": bool(_get(ev, "tz_assumed", False)),
            "time_precision": precision,
        }
        if precision == "date":
            w = _window_for(ev, timed, tz)
            row.update(w)
            row["timestamp_display"] = w["window_display"]
            sort_at = datetime.fromisoformat(w["window_start_utc"])
        else:
            row.update({"window_start_utc": t.isoformat(), "window_end_utc": t.isoformat(),
                        "window_basis": []})
            row["timestamp_display"] = t.astimezone(tz).strftime(
                "%d %b %Y, %H:%M:%S %Z" if precision == "second" else "%d %b %Y, %H:%M %Z")
            if _attrs(ev).get("local_time_only") and _get(ev, "timestamp_original"):
                # e.g. an organisation's logs in its own (unstated) zone: show as written, not as IST
                try:
                    local = datetime.strptime(str(_get(ev, "timestamp_original")), "%m/%d/%Y %H:%M:%S")
                    row["timestamp_display"] = local.strftime("%d %b %Y, %H:%M:%S") + " (local time, zone not stated)"
                except ValueError:
                    pass
            corr = _attrs(ev).get("clock_correction_minutes")
            if corr:
                row["clock_correction_minutes"] = corr
                row["timestamp_display"] += f" (clock corrected +{corr // 60}:{corr % 60:02d})"
            sort_at = t
        row["_sort"] = (sort_at, 1 if precision == "date" else 0, row["source"], _position(ev), row["event_id"])
        rows.append(row)
    rows.sort(key=lambda r: r["_sort"])
    for r in rows:
        del r["_sort"]

    timed_by_source = defaultdict(list)
    for t, e in timed:
        if _attrs(e).get("platform") not in NO_GAP_PLATFORMS:
            timed_by_source[_source_of(e)].append((t, e))
    gaps = find_gaps(timed_by_source, gap_factor=gap_factor, min_gap_minutes=min_gap_minutes, tz=tz)
    conflicts += find_conflicts(dated, timed, tz, received_at=received_at, tolerance_minutes=tolerance_minutes)
    return {"timeline": rows, "gaps": gaps, "conflicts": conflicts, "unparsed": unparsed}
