"""Reader for CERT Insider Threat Test Dataset files (r4.2 layout).

Files and columns (from the release readme):
  logon.csv   id, date, user, pc, activity (Logon / Logoff)
  device.csv  id, date, user, pc, activity (Connect / Disconnect)
  file.csv    id, date, user, pc, filename, content
  email.csv   id, date, user, pc, to, cc, bcc, from, size, attachments, content
  http.csv    id, date, user, pc, url, content
Dates look like 01/02/2010 07:11:45 (month first). Files are read as a stream,
so the multi-gigabyte http.csv never has to fit in memory.
"""
from __future__ import annotations

import csv
import sys
from datetime import datetime
from pathlib import Path
from typing import Iterator

from .insider import Activity

KINDS = {
    ("id", "date", "user", "pc", "activity"): None,  # logon or device: decided by values
    ("id", "date", "user", "pc", "filename", "content"): "file",
    ("id", "date", "user", "pc", "to", "cc", "bcc", "from", "size", "attachments", "content"): "email",
    ("id", "date", "user", "pc", "url", "content"): "http",
}
FILES = ("logon.csv", "device.csv", "file.csv", "email.csv", "http.csv")

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))


def header_kind(header: list[str]) -> str | None:
    h = tuple(c.strip().lower() for c in header)
    if h in KINDS:
        return KINDS[h] or "logon_or_device"
    # some copies of email.csv name the column attachment_count
    if h == ("id", "date", "user", "pc", "to", "cc", "bcc", "from", "size", "attachment_count", "content"):
        return "email"
    return None


def parse_date(s: str) -> datetime:
    return datetime.strptime(s.strip(), "%m/%d/%Y %H:%M:%S")


def row_to_activity(kind: str, row: list[str], ref: str | None = None) -> Activity | None:
    try:
        ts = parse_date(row[1])
    except (ValueError, IndexError):
        return None
    user, pc = row[2], row[3]
    if kind == "logon_or_device":
        act = row[4].strip().lower()
        k = {"logon": "logon", "logoff": "logoff", "connect": "usb_connect", "disconnect": "usb_disconnect"}.get(act)
        return Activity(user, ts, k, pc, {"activity": row[4]}, ref) if k else None
    if kind == "file":
        return Activity(user, ts, "file", pc, {"filename": row[4], "content": row[5][:200] if len(row) > 5 else ""}, ref)
    if kind == "email":
        return Activity(user, ts, "email", pc, {"to": row[4], "cc": row[5], "bcc": row[6], "from": row[7],
                                               "size": row[8], "attachments": row[9],
                                               "content": row[10][:200] if len(row) > 10 else ""}, ref)
    if kind == "http":
        return Activity(user, ts, "http", pc, {"url": row[4], "content": row[5][:300] if len(row) > 5 else ""}, ref)
    return None


BY_NAME = {"logon.csv": "logon_or_device", "device.csv": "logon_or_device", "file.csv": "file",
           "email.csv": "email", "http.csv": "http"}


def read_file(path: Path, *, with_refs: bool = False) -> Iterator[Activity]:
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        header = next(reader, None)
        kind = header_kind(header or [])
        first_is_data = False
        if kind is None and header and header[0].startswith("{") and BY_NAME.get(path.name.lower()):
            kind, first_is_data = BY_NAME[path.name.lower()], True  # some copies have no header row
        if kind is None:
            raise ValueError(f"{path.name}: not a CERT log file (header {header})")
        if first_is_data:
            a = row_to_activity(kind, header, f"{path.name}:1" if with_refs else None)
            if a is not None:
                yield a
        for row in reader:
            a = row_to_activity(kind, row, f"{path.name}:{reader.line_num}" if with_refs else None)
            if a is not None:
                yield a


def read_folder(folder: Path, *, skip: tuple[str, ...] = (), progress=None) -> Iterator[Activity]:
    for name in FILES:
        p = Path(folder) / name
        if name in skip or not p.exists():
            continue
        n = 0
        for a in read_file(p):
            n += 1
            if progress and n % 1_000_000 == 0:
                progress(f"{name}: {n:,} rows")
            yield a
        if progress:
            progress(f"{name}: {n:,} rows done")
