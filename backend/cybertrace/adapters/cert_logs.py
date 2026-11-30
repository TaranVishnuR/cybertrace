"""Organisational activity logs in CERT format (logon / device / file / email / http .csv).

For an insider-threat complaint the organisation exports the logs of the
person concerned (see scripts/cert_extract_user.py). Each row becomes one
event: logon, logoff, usb_connect, usb_disconnect, file_copy, email_sent or
web_visit, with the user as actor and the PC in the attributes.

CERT timestamps carry no time zone (the organisation's local time). They are
flagged tz_assumed, ordered as if IST internally (all rows share one clock),
and DISPLAYED as written, marked "local time, zone not stated", never as IST.

Traceability: `text` is a readable summary of the row; locator gives the
row's line in the file, and attributes.fields keeps every original column.
"""
from __future__ import annotations

import csv
import io
from pathlib import Path

from .common import DraftEvent, line_spans, read_text
from ..cert_format import BY_NAME, header_kind, parse_date

NAME = "cert_logs"
VERSION = "1.0"

ACTIONS = {"logon": "logon", "logoff": "logoff", "usb_connect": "usb_connect", "usb_disconnect": "usb_disconnect",
           "file": "file_copy", "email": "email_sent", "http": "web_visit"}


def sniff(path: Path) -> bool:
    text, _ = read_text(path)
    first = text.split("\n", 1)[0].strip().split(",")
    return header_kind(first) is not None or (first[0].startswith("{") and Path(path).name.lower() in BY_NAME)


def parse(path: Path, source_name: str = "") -> list[DraftEvent]:
    text, encoding = read_text(path)
    spans = line_spans(text)
    reader = csv.reader(io.StringIO(text, newline=""))
    header = next(reader, None) or []
    kind = header_kind(header)
    rows_iter = reader
    if kind is None:
        kind = BY_NAME.get(Path(source_name or path).name.lower())
        rows_iter = [header] + list(reader) if kind else []
    events: list[DraftEvent] = []
    prev = 1 if header_kind(header) else 0
    for row in rows_iter:
        line = getattr(reader, "line_num", prev + 1) if rows_iter is reader else prev + 1
        prev = line
        if len(row) < 5:
            continue
        try:
            ts = parse_date(row[1])
        except ValueError:
            continue
        user, pc = row[2], row[3]
        if kind == "logon_or_device":
            k = {"logon": "logon", "logoff": "logoff", "connect": "usb_connect",
                 "disconnect": "usb_disconnect"}.get(row[4].strip().lower())
            if not k:
                continue
            summary = f"{row[4]} on {pc}" if k.startswith("log") else f"USB drive {row[4].lower()}ed on {pc}"
            fields = {"activity": row[4]}
        elif kind == "file":
            k, summary = "file", f"Copied {row[4]} on {pc}"
            fields = {"filename": row[4], "content": row[5][:200] if len(row) > 5 else ""}
        elif kind == "email":
            k = "email"
            recips = "; ".join(x for x in (row[4], row[5], row[6]) if x)
            summary = f"E-mail from {row[7]} to {recips} ({row[9]} attachment(s), {row[8]} bytes)"
            fields = {"to": row[4], "cc": row[5], "bcc": row[6], "from": row[7], "size": row[8],
                      "attachments": row[9], "content": row[10][:200] if len(row) > 10 else ""}
        elif kind == "http":
            k, summary = "http", f"Visited {row[4]}"
            fields = {"url": row[4], "content": row[5][:300] if len(row) > 5 else ""}
        else:
            continue
        start = spans[line - 1][0] if line - 1 < len(spans) else None
        end = spans[line - 1][1] if line - 1 < len(spans) else None
        events.append(DraftEvent(
            timestamp=ts, timestamp_original=row[1], actor=user, action=ACTIONS[k], text=summary,
            locator={"line_start": line, "line_end": line, "char_start": start, "char_end": end, "row_id": row[0]},
            time_precision="second",
            attributes={"platform": "cert_logs", "cert_kind": k, "pc": pc, "fields": fields, "encoding": encoding,
                        "local_time_only": True},
        ))
    return events
