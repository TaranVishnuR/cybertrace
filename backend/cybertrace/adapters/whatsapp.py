"""WhatsApp chat export (.txt, "Without media") adapter.

Supports both export styles:
  Android:  30/10/26, 7:05 pm - +91 70000 12345: message
            30/10/2026, 19:05 - Name: message
  iPhone:   [30/10/26, 7:05:12 PM] Name: message      (lines often start with U+200E)

Handles 12/24-hour times, the narrow no-break space newer phones put before
"pm", multi-line messages, CRLF or LF line endings, system lines, media
placeholders, deleted and edited messages.

Day/month order is detected from the whole file (a first field above 12 means
day-first, a second field above 12 means month-first). If the file never
disambiguates, day-first is assumed (Indian phones) and recorded as
date_order_assumed=True on every event.

Note: text exports do NOT mark forwarded messages; WhatsApp drops that flag.

Traceability: `text` is an exact slice of the decoded file
(file_text[locator.text_start:locator.char_end]).
"""
from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from ..entities import PHONE_RE, normalize_phone
from .common import DraftEvent, line_spans, read_text

NAME = "whatsapp_txt"
VERSION = "1.0"

_DATE = r"\d{1,4}[/.\-]\d{1,2}[/.\-]\d{1,4}"
_TIME = r"\d{1,2}[:.]\d{2}(?:[:.]\d{2})?(?:[\s  ]?[AaPp]\.?\s?[Mm]\.?)?"
_MARKS = "[‎‏﻿]*"
ANDROID_RE = re.compile(rf"^{_MARKS}(?P<date>{_DATE}),?\s(?P<time>{_TIME})\s[-–]\s(?P<rest>.*)$")
IOS_RE = re.compile(rf"^{_MARKS}\[(?P<date>{_DATE}),?\s(?P<time>{_TIME})\]\s(?P<rest>.*)$")
_TIME_PARTS = re.compile(r"(\d{1,2})[:.](\d{2})(?:[:.](\d{2}))?\s*([AaPp])?")

SYSTEM_HINTS = (
    "messages and calls are end-to-end encrypted", "messages to this chat and calls are now secured",
    "created group", "added", "left", "removed", "changed the subject", "changed this group's",
    "changed the group description", "joined using this group's invite link", "security code changed",
    "changed to +", "changed their phone number", "is a contact", "disappearing messages",
)
MEDIA_MARKERS = ("<media omitted>", "image omitted", "video omitted", "audio omitted",
                 "sticker omitted", "gif omitted", "document omitted", "contact card omitted",
                 "<attached:")
DELETED_MARKERS = ("this message was deleted", "you deleted this message")
EDITED_MARKER = "<this message was edited>"


def _match(line: str):
    m = IOS_RE.match(line)
    if m:
        return "ios", m
    m = ANDROID_RE.match(line)
    if m:
        return "android", m
    return None, None


def sniff(text: str) -> bool:
    hits = sum(1 for _, _, line in line_spans(text[:20000])[:50] if _match(line)[0])
    return hits >= 2 or (hits == 1 and len(text) < 2000)


def _date_order(dates: list[str]) -> tuple[str, bool]:
    parts = [re.split(r"[/.\-]", d) for d in dates]
    if any(len(p[0]) == 4 for p in parts):
        return "ymd", False
    if any(int(p[0]) > 12 for p in parts):
        return "dmy", False
    if any(int(p[1]) > 12 for p in parts):
        return "mdy", False
    return "dmy", True


def _to_datetime(date_s: str, time_s: str, order: str) -> tuple[datetime, str]:
    a, b, c = (int(x) for x in re.split(r"[/.\-]", date_s))
    if order == "ymd":
        y, mo, d = a, b, c
    elif order == "mdy":
        mo, d, y = a, b, c
    else:
        d, mo, y = a, b, c
    if y < 100:
        y += 2000
    t = _TIME_PARTS.search(time_s.replace(" ", " ").replace(" ", " ").replace(".", ":", 1))
    hh, mm, ss, ampm = int(t.group(1)), int(t.group(2)), t.group(3), t.group(4)
    if ampm:
        hh = hh % 12 + (12 if ampm.lower() == "p" else 0)
    precision = "second" if ss else "minute"
    return datetime(y, mo, d, hh, mm, int(ss or 0)), precision


def _classify(sender: str | None, body: str) -> tuple[str, dict]:
    low = body.strip("‎‏ ").lower()
    attrs: dict = {}
    if low.endswith(EDITED_MARKER):
        attrs["edited"] = True
    if sender is None:
        return "system", attrs
    if any(low.startswith(m) or low == m for m in MEDIA_MARKERS):
        return "media_omitted", attrs
    if low in DELETED_MARKERS:
        return "message_deleted", attrs
    return "message", attrs


def _split_sender(rest: str) -> tuple[str | None, int]:
    """Return (sender, offset of message text within rest)."""
    idx = rest.find(": ")
    if idx > 0:
        candidate = rest[:idx].strip("‎‏ ")
        if len(candidate) <= 60 and not any(h in rest.lower() for h in SYSTEM_HINTS[:2]):
            return candidate, idx + 2
    if rest.endswith(":") and 0 < len(rest) <= 61:   # message with empty body
        return rest[:-1].strip("‎‏ "), len(rest)
    return None, 0


def parse(path: Path, source_name: str = "") -> list[DraftEvent]:
    text, encoding = read_text(path)
    lines = line_spans(text)

    headers = []  # (line_index, style, match)
    for i, (_, _, line) in enumerate(lines):
        style, m = _match(line)
        if style:
            headers.append((i, style, m))
    if not headers:
        return []
    order, order_assumed = _date_order([m.group("date") for _, _, m in headers])
    chat_with = re.sub(r"^WhatsApp Chat (?:with |- )?|\.txt$", "", Path(source_name).name).strip() or None

    events: list[DraftEvent] = []
    for n, (i, style, m) in enumerate(headers):
        next_i = headers[n + 1][0] if n + 1 < len(headers) else len(lines)
        line_start, _, _ = lines[i]
        # last non-empty line of this block
        j = next_i - 1
        while j > i and not lines[j][2].strip():
            j -= 1
        block_end = lines[j][1]

        rest_offset = line_start + m.start("rest")
        sender, msg_off = _split_sender(m.group("rest"))
        text_start = rest_offset + msg_off if sender else rest_offset
        body = text[text_start:block_end]

        ts, precision = _to_datetime(m.group("date"), m.group("time"), order)
        action, attrs = _classify(sender, body)
        attrs.update({
            "platform": "whatsapp", "export_style": style, "date_order": order,
            "date_order_assumed": order_assumed, "encoding": encoding,
        })
        if chat_with:
            attrs["chat_with"] = chat_with

        extra = []
        if sender:
            pm = PHONE_RE.search(sender)
            if pm and normalize_phone(pm.group(0)):
                extra.append({"type": "phone", "value": normalize_phone(pm.group(0)),
                              "raw": pm.group(0), "start": pm.start(), "end": pm.end(), "field": "actor"})

        events.append(DraftEvent(
            timestamp=ts,
            timestamp_original=f"{m.group('date')}, {m.group('time')}",
            actor=sender,
            action=action,
            text=body,
            locator={"line_start": i + 1, "line_end": j + 1, "char_start": line_start,
                     "char_end": block_end, "text_start": text_start},
            time_precision=precision,
            attributes=attrs,
            extra_entities=extra,
        ))
    return events
