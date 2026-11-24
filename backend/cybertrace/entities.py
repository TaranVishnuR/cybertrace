"""Entity extraction with normalisation and character offsets.

Extractors run in priority order. Once a span of text is claimed (for example
by a URL), later extractors cannot claim any part of it, so an e-mail inside a
URL, or a UPI ID that looks like an e-mail, is only reported once.

Phase 1 covers: url, upi, email, sha256/sha1/md5, account, ifsc, phone, ipv4.
Phase 2 adds: defanged URLs (hxxp, [.]), IPv6, @usernames.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Callable, Iterator
from urllib.parse import urlsplit, urlunsplit


@dataclass(frozen=True)
class Entity:
    type: str
    value: str       # normalised value, used for matching
    raw: str         # exactly as it appears in the text
    start: int       # character offsets into the input text
    end: int

    def to_dict(self) -> dict:
        return asdict(self)


# Common UPI handles (PSP suffixes). Extend this list as you meet new ones.
UPI_HANDLES = frozenset({
    "okaxis", "okhdfcbank", "okicici", "oksbi", "ybl", "ibl", "axl", "paytm", "ptyes",
    "ptaxis", "pthdfc", "ptsbi", "upi", "apl", "yapl", "rapl", "jupiteraxis", "fbl",
    "axisbank", "icici", "hdfcbank", "sbi", "kotak", "kmbl", "yesbank", "yesbankltd",
    "idfcfirst", "indus", "federal", "pnb", "barodampay", "unionbank", "cnrb",
    "boi", "aubank", "freecharge", "airtel", "jio", "slice", "naviaxis", "waicici",
    "wahdfcbank", "waaxis", "wasbi", "abfspay", "axisb", "dbs", "rbl", "postbank",
})

_TRAILING = ".,;:!?)]}>'\""

URL_RE = re.compile(r"\b(?:https?://|www\.)[^\s<>\"'`]+", re.IGNORECASE)
UPI_RE = re.compile(r"(?<![\w.\-])([A-Za-z0-9][\w.\-]{1,255})@([A-Za-z][A-Za-z0-9]{1,63})(?![\w@\-]|\.[A-Za-z0-9])")
EMAIL_RE = re.compile(r"(?<![\w.+\-])[\w.+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}(?![\w\-])")
HASH_RES = (
    ("sha256", re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")),
    ("sha1", re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")),
    ("md5", re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")),
)
# Account numbers only next to a context word, to avoid matching every long number.
ACCOUNT_RE = re.compile(
    r"\b(?:a/?c|acct|account)(?:\s*(?:no|number|num))?\.?\s*[:#\-]?\s*"
    r"(?P<num>[Xx*]{2,}\d{3,6}|\d{9,18})(?!\d)",
    re.IGNORECASE,
)
IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
PHONE_RE = re.compile(r"(?<![\d+])(?:(?:\+|00)?91[\s\-]?|0)?([6-9]\d{4})[\s\-]?(\d{5})(?!\d)")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")


# ----------------------------------------------------------- normalisation
def normalize_phone(raw: str) -> str | None:
    digits = re.sub(r"\D", "", raw)
    if digits.startswith("0091"):
        digits = digits[4:]
    elif len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    elif len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]
    if len(digits) == 10 and digits[0] in "6789":
        return "+91" + digits
    return None


def normalize_url(raw: str) -> str:
    url = raw if "://" in raw else "http://" + raw
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    netloc = host + (f":{parts.port}" if parts.port else "")
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "", parts.query, ""))


def normalize_value(entity_type: str, value: str) -> str:
    """Normalise an entity value so equal things compare equal across sources."""
    v = value.strip()
    if entity_type == "phone":
        return normalize_phone(v) or re.sub(r"\D", "", v)
    if entity_type == "url":
        return normalize_url(v)
    if entity_type in {"email", "upi", "sha256", "sha1", "md5"}:
        return v.casefold()
    if entity_type == "account":
        return re.sub(r"[\s\-]", "", v).upper()
    if entity_type == "ifsc":
        return v.upper()
    return v.casefold()


# ---------------------------------------------------------------- matchers
Match = tuple[str, str, int, int]  # (type, raw, start, end)


def _urls(text: str) -> Iterator[Match]:
    for m in URL_RE.finditer(text):
        raw = m.group(0).rstrip(_TRAILING)
        if len(raw) > 8:
            yield "url", raw, m.start(), m.start() + len(raw)


def _upis(text: str) -> Iterator[Match]:
    for m in UPI_RE.finditer(text):
        if m.group(2).lower() in UPI_HANDLES:
            yield "upi", m.group(0), m.start(), m.end()


def _emails(text: str) -> Iterator[Match]:
    for m in EMAIL_RE.finditer(text):
        yield "email", m.group(0), m.start(), m.end()


def _hashes(text: str) -> Iterator[Match]:
    for name, rx in HASH_RES:
        for m in rx.finditer(text):
            s = m.group(0)
            if any(c.isalpha() for c in s):  # all-digit strings are not hashes
                yield name, s, m.start(), m.end()


def _accounts(text: str) -> Iterator[Match]:
    for m in ACCOUNT_RE.finditer(text):
        yield "account", m.group("num"), m.start("num"), m.end("num")


def _ifsc(text: str) -> Iterator[Match]:
    for m in IFSC_RE.finditer(text):
        yield "ifsc", m.group(0), m.start(), m.end()


def _phones(text: str) -> Iterator[Match]:
    for m in PHONE_RE.finditer(text):
        if normalize_phone(m.group(0)):
            yield "phone", m.group(0), m.start(), m.end()


def _ipv4(text: str) -> Iterator[Match]:
    for m in IPV4_RE.finditer(text):
        if all(0 <= int(p) <= 255 and (p == "0" or not p.startswith("0")) for p in m.group(0).split(".")):
            yield "ipv4", m.group(0), m.start(), m.end()


EXTRACTORS: tuple[Callable[[str], Iterator[Match]], ...] = (
    _urls, _upis, _emails, _hashes, _accounts, _ifsc, _phones, _ipv4,
)


def extract_entities(text: str) -> list[Entity]:
    """Return entities in order of appearance. Overlapping spans are not allowed."""
    claimed: list[tuple[int, int]] = []
    found: list[Entity] = []
    for extractor in EXTRACTORS:
        for etype, raw, start, end in extractor(text):
            if any(start < e and s < end for s, e in claimed):
                continue
            claimed.append((start, end))
            found.append(Entity(etype, normalize_value(etype, raw), raw, start, end))
    found.sort(key=lambda e: e.start)
    return found
