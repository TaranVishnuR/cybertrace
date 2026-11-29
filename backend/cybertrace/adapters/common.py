"""Shared types and helpers for evidence adapters.

An adapter turns one evidence file into a list of DraftEvents. It does not
assign IDs, convert to UTC or run the general entity extractor; ingest.py does
that the same way for every adapter.

Traceability rule: every DraftEvent says exactly where it came from in
`locator`, and `text` must be an exact slice of the decoded file whenever the
format allows it (see each adapter's docstring for the exceptions).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path


class UnsupportedEvidence(Exception):
    """No adapter can read this file."""


@dataclass
class DraftEvent:
    timestamp: datetime | None          # naive = local time with zone unknown
    timestamp_original: str | None      # exactly as written in the source
    actor: str | None
    action: str
    text: str                           # content that entities are extracted from
    locator: dict                       # where in the file this came from
    time_precision: str = "second"      # "second" | "minute" | "date"
    attributes: dict = field(default_factory=dict)
    # Adapter-specific entities, e.g. a sender's phone number or a UPI reference.
    # Each: {"type", "value", "raw", "start", "end", "field"}; offsets are within `field`.
    extra_entities: list[dict] = field(default_factory=list)


def decode_text(data: bytes) -> tuple[str, str]:
    """Decode bytes without changing line endings, so character offsets stay exact."""
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace"), "utf-8-sig"
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16"), "utf-16"
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace"), "cp1252"


def read_text(path: Path) -> tuple[str, str]:
    return decode_text(Path(path).read_bytes())


def line_spans(text: str) -> list[tuple[int, int, str]]:
    """(start, end_without_newline, line_text) for each line, offsets into text."""
    spans, pos = [], 0
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        spans.append((pos, pos + len(body), body))
        pos += len(line)
    return spans
