"""Reader for CERT Insider Threat Test Dataset files (r4.2, r5.x and r6.x layouts).

Files and columns (from the release readmes):
  logon.csv   id, date, user, pc, activity (Logon / Logoff)
  device.csv  id, date, user, pc, [file_tree,] activity (Connect / Disconnect)
  file.csv    id, date, user, pc, filename, [activity, to_removable_media, from_removable_media,] content
  email.csv   id, date, user, pc, to, cc, bcc, from, [activity,] size, attachments, content
  http.csv    id, date, user, pc, url, [activity,] content
Columns are found by NAME, so the extra columns of later releases are fine.
Later releases also log file opens / deletes and e-mail views: r4.2's file.csv
only holds copies to removable media, so when a to_removable_media column exists
only those rows count as file copies, and when an e-mail activity column exists
only "Send" rows count (r5.2 also logs every received copy as "Receive").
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

FILES = ("logon.csv", "device.csv", "file.csv", "email.csv", "http.csv")
# positional layout of r4.2 files, used when a copy has no header row
DEFAULT_COLUMNS = {
    "logon_or_device": ("id", "date", "user", "pc", "activity"),
    "file": ("id", "date", "user", "pc", "filename", "content"),
    "email": ("id", "date", "user", "pc", "to", "cc", "bcc", "from", "size", "attachments", "content"),
    "http": ("id", "date", "user", "pc", "url", "content"),
}

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))


def _names(header: list[str]) -> list[str]:
    return [c.strip().lower().lstrip("\ufeff") for c in header]


def header_kind(header: list[str]) -> str | None:
    h = _names(header)
    if h[:4] != ["id", "date", "user", "pc"]:
        return None
    if "url" in h:
        return "http"
    if "filename" in h:
        return "file"
    if "to" in h and "from" in h:
        return "email"
    if "activity" in h and set(h) <= {"id", "date", "user", "pc", "activity", "file_tree"}:
        return "logon_or_device"
    return None


def columns(kind: str, header: list[str] | None) -> dict[str, int]:
    """Column name -> index; attachment_count is read as attachments."""
    names = _names(header) if header and header_kind(header) else list(DEFAULT_COLUMNS[kind])
    cols = {n: i for i, n in enumerate(names)}
    if "attachment_count" in cols and "attachments" not in cols:
        cols["attachments"] = cols["attachment_count"]
    return cols


def fields(kind: str, row: list[str], cols: dict[str, int]) -> dict | None:
    """The detail fields of one row, or None when the row should not count (e-mail views, non-USB file events)."""
    def g(name: str, limit: int | None = None) -> str:
        i = cols.get(name)
        v = row[i] if i is not None and i < len(row) else ""
        return v[:limit] if limit else v
    if kind == "logon_or_device":
        return {"activity": g("activity")}
    if kind == "file":
        if "to_removable_media" in cols and g("to_removable_media").strip().lower() not in ("true", "1"):
            return None
        return {"filename": g("filename"), "content": g("content", 200)}
    if kind == "email":
        act = g("activity").strip().lower()
        if act and act != "send":      # r5+ also logs Receive (and View) rows; only sent mail counts
            return None
        return {"to": g("to"), "cc": g("cc"), "bcc": g("bcc"), "from": g("from"), "size": g("size"),
                "attachments": g("attachments"), "content": g("content", 200)}
    if kind == "http":
        return {"url": g("url"), "content": g("content", 300), "activity": g("activity")}
    return None


def parse_date(s: str) -> datetime:
    return datetime.strptime(s.strip(), "%m/%d/%Y %H:%M:%S")


def row_to_activity(kind: str, row: list[str], ref: str | None = None,
                    cols: dict[str, int] | None = None) -> Activity | None:
    try:
        ts = parse_date(row[1])
    except (ValueError, IndexError):
        return None
    cols = cols or columns(kind, None)
    f = fields(kind, row, cols)
    if f is None:
        return None
    user, pc = row[2], row[3]
    if kind == "logon_or_device":
        k = {"logon": "logon", "logoff": "logoff", "connect": "usb_connect",
             "disconnect": "usb_disconnect"}.get(f["activity"].strip().lower())
        return Activity(user, ts, k, pc, f, ref) if k else None
    return Activity(user, ts, kind, pc, f, ref)


BY_NAME = {"logon.csv": "logon_or_device", "device.csv": "logon_or_device", "file.csv": "file",
           "email.csv": "email", "http.csv": "http"}


def read_file_rows(path: Path, *, with_refs: bool = False, skip_rows: int = 0) -> Iterator[tuple[int, Activity | None]]:
    """(data rows read so far, activity or None) for every data row; the first skip_rows rows are passed over
    without being interpreted (used to resume an interrupted run)."""
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        header = next(reader, None)
        kind = header_kind(header or [])
        first_is_data = False
        if kind is None and header and header[0].startswith("{") and BY_NAME.get(path.name.lower()):
            kind, first_is_data = BY_NAME[path.name.lower()], True  # some copies have no header row
        if kind is None:
            raise ValueError(f"{path.name}: not a CERT log file (header {header})")
        cols = columns(kind, None if first_is_data else header)
        n = 0
        if first_is_data:
            n = 1
            if n > skip_rows:
                yield n, row_to_activity(kind, header, f"{path.name}:1" if with_refs else None, cols)
        for row in reader:
            n += 1
            if n <= skip_rows:
                continue
            yield n, row_to_activity(kind, row, f"{path.name}:{reader.line_num}" if with_refs else None, cols)


def read_file(path: Path, *, with_refs: bool = False) -> Iterator[Activity]:
    for _, a in read_file_rows(path, with_refs=with_refs):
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
