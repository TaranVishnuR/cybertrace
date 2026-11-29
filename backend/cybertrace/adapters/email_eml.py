"""E-mail (.eml) adapter.

Produces one "email_received" event per message, timed by the Date header
(which carries its own zone, so tz is never assumed). Records what phishing
analysis needs later:
  * From display name vs address, Reply-To and Return-Path mismatches
  * the Received chain: each hop's host, IP addresses and time
  * SPF/DKIM/DMARC results from Authentication-Results
  * links from the HTML part with their visible text, flagging links whose
    visible text shows a different domain from the real target
  * attachments with size and SHA-256

Traceability: `text` is built as "From/To/Reply-To/Subject headers + blank
line + body"; it is not a byte slice, because bodies are usually
quoted-printable or base64 encoded. locator names the MIME part used, so the
text can be rebuilt from the original file.
"""
from __future__ import annotations

import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from .common import DraftEvent

NAME = "email_eml"
VERSION = "1.0"

IP_RE = re.compile(r"\[?((?:\d{1,3}\.){3}\d{1,3})\]?")
DOMAIN_IN_TEXT_RE = re.compile(r"(?:https?://)?((?:[a-z0-9\-]+\.)+[a-z]{2,})", re.IGNORECASE)


class _LinkCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[dict] = []
        self.text_parts: list[str] = []
        self._href: str | None = None
        self._anchor: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._anchor = []
        if tag in ("br", "p", "div", "tr", "li"):
            self.text_parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        if tag == "a" and self._href is not None:
            self.links.append({"href": self._href, "text": "".join(self._anchor).strip()})
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text_parts.append(data)
        if self._href is not None:
            self._anchor.append(data)


def _host(url: str) -> str:
    try:
        return (urlsplit(url if "://" in url else "http://" + url).hostname or "").lower()
    except ValueError:
        return ""


def _registrable(host: str) -> str:
    parts = host.lower().split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "gov", "ac", "org", "net", "nic") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def sniff(head: bytes) -> bool:
    sample = head[:4096].decode("latin-1").lower()
    return sum(h in sample for h in ("from:", "to:", "subject:", "date:", "received:", "message-id:")) >= 3


def _received_hops(values: list[str]) -> list[dict]:
    hops = []
    for raw in values:
        flat = " ".join(raw.split())
        body, _, when = flat.rpartition(";")
        hop = {
            "from": (re.search(r"\bfrom\s+(\S+)", body) or [None, None])[1],
            "by": (re.search(r"\bby\s+(\S+)", body) or [None, None])[1],
            "ips": [ip for ip in IP_RE.findall(body) if all(0 <= int(p) <= 255 for p in ip.split("."))],
            "time_original": when.strip() or None,
            "time_utc": None,
        }
        try:
            hop["time_utc"] = parsedate_to_datetime(when.strip()).isoformat()
        except (TypeError, ValueError, IndexError):
            pass
        hops.append(hop)
    return hops


def _auth_results(values: list[str]) -> dict:
    out = {}
    joined = " ".join(values).lower()
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(\w+)", joined)
        if m:
            out[mech] = m.group(1)
    return out


def parse(path: Path, source_name: str = "") -> list[DraftEvent]:
    data = Path(path).read_bytes()
    msg = BytesParser(policy=policy.default).parsebytes(data)

    def h(name: str) -> str:
        v = msg.get(name)
        return str(v) if v is not None else ""

    from_pairs = getaddresses([h("From")])
    from_display, from_addr = (from_pairs[0] if from_pairs else ("", ""))
    reply_to = [a for _, a in getaddresses([h("Reply-To")]) if a]
    return_path = h("Return-Path").strip("<> ") or None
    from_domain = from_addr.rpartition("@")[2].lower() if from_addr else None

    plain_part = msg.get_body(preferencelist=("plain",))
    html_part = msg.get_body(preferencelist=("html",))
    links: list[dict] = []
    html_text = ""
    if html_part is not None:
        collector = _LinkCollector()
        collector.feed(html_part.get_content())
        links = collector.links
        html_text = re.sub(r"\n\s*\n+", "\n\n", "".join(collector.text_parts)).strip()
    if plain_part is not None:
        body, part_used = plain_part.get_content().strip(), "text/plain"
    else:
        body, part_used = html_text, ("text/html" if html_part is not None else None)

    for link in links:
        shown = DOMAIN_IN_TEXT_RE.search(link["text"] or "")
        target = _host(link["href"] or "")
        link["target_host"] = target or None
        link["text_shows_different_domain"] = bool(
            shown and target and _registrable(shown.group(1)) != _registrable(target))

    attachments = []
    for part in msg.iter_attachments():
        payload = part.get_payload(decode=True) or b""
        attachments.append({"filename": part.get_filename(), "content_type": part.get_content_type(),
                            "size_bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()})

    header_block = "\n".join(f"{k}: {v}" for k, v in (
        ("From", h("From")), ("To", h("To")), ("Cc", h("Cc")), ("Reply-To", h("Reply-To")),
        ("Subject", h("Subject"))) if v)
    text = f"{header_block}\n\n{body}"

    hops = _received_hops([str(v) for v in msg.get_all("Received", [])])
    extra: list[dict] = []
    for i, hop in enumerate(hops):
        for ip in hop["ips"]:
            extra.append({"type": "ipv4", "value": ip, "raw": ip, "start": None, "end": None,
                          "field": f"header:Received[{i}]"})
    for i, link in enumerate(links):
        if link["href"] and link["href"].lower().startswith(("http://", "https://")):
            extra.append({"type": "url", "value": link["href"], "raw": link["href"], "start": None,
                          "end": None, "field": f"html:a[{i}].href"})

    ts, ts_original = None, h("Date") or None
    if ts_original:
        try:
            ts = parsedate_to_datetime(ts_original)
        except (TypeError, ValueError, IndexError):
            ts = None

    attrs = {
        "subject": h("Subject") or None,
        "message_id": h("Message-ID") or None,
        "from_display": from_display or None,
        "from_address": from_addr.lower() or None,
        "from_domain": from_domain,
        "to": [a for _, a in getaddresses([h("To")]) if a],
        "reply_to": reply_to,
        "reply_to_differs": bool(reply_to and from_addr and
                                 any(a.lower() != from_addr.lower() for a in reply_to)),
        "return_path": return_path,
        "return_path_differs": bool(return_path and from_domain and
                                    return_path.rpartition("@")[2].lower() != from_domain),
        "authentication": _auth_results([str(v) for v in msg.get_all("Authentication-Results", [])]),
        "received_hops": hops,
        "links": links,
        "attachments": attachments,
    }
    return [DraftEvent(
        timestamp=ts,
        timestamp_original=ts_original,
        actor=from_addr.lower() or None,
        action="email_received",
        text=text,
        locator={"mime_part": part_used, "text_built_from": ["From", "To", "Cc", "Reply-To", "Subject", "body"]},
        time_precision="second",
        attributes=attrs,
        extra_entities=extra,
    )]
