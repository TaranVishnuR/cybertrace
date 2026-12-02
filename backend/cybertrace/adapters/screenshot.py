"""Chat screenshot adapter (.png / .jpg) using Tesseract OCR.

Reads a messaging-app screenshot (WhatsApp-style) into one event per chat
bubble:
  * the top bar gives the contact name or number (left-hand bubbles' sender);
  * a centred date chip ("30 October 2026") sets the date for the bubbles below;
  * every bubble ends with its time ("7:05 pm"), which closes the bubble;
  * left-aligned bubbles are from the contact, right-aligned ones from the
    phone's owner;
  * lines wrapped inside a URL, e-mail or UPI ID are re-joined without a space.

An image with no chat structure becomes a single "image_text" event holding
all recognised text, so entities in any picture are still found.

OCR is imperfect: every event records the OCR engine, language and word
confidences (mean and minimum), and `text` is what OCR read, not a byte
slice of the file. locator.bbox gives the bubble's pixel box in the image so
an officer can check it against the picture.

Pre-processing: images narrower than CYBERTRACE_OCR_ENLARGE_BELOW (default
500 px) are enlarged 2x before OCR. Forwarded screenshots are often
downscaled and Tesseract fails on small text. In the evaluation suite a 45%
downscale drops entity recall to 0.47 without this step and 0.89 with it;
enlarging images that are already a normal size made results slightly worse,
hence the threshold. Bubble boxes are reported in the ORIGINAL image's pixel
coordinates. Safe character fixes are applied inside identifiers (see
fix_ocr_text).

Configuration: CYBERTRACE_TESSERACT_CMD (path to tesseract.exe on Windows),
CYBERTRACE_OCR_LANG (default "eng"; "eng+hin" for Hindi text),
CYBERTRACE_OCR_ENLARGE_BELOW (default 500; 0 disables enlarging).
"""
from __future__ import annotations

import os
import re
import statistics
from datetime import datetime
from pathlib import Path

from ..entities import PHONE_RE, normalize_phone
from .common import DraftEvent, UnsupportedEvidence

MAX_PIXELS = 40_000_000   # ~ 6300 x 6300; real phone screenshots are far smaller

NAME = "screenshot_ocr"
VERSION = "1.0"

TIME_LINE_RE = re.compile(r"^\s*(\d{1,2})[:.](\d{2})\s*([AaPp])\.?\s*[Mm]\.?\s*[^\w]*$|^\s*(\d{1,2})[:.](\d{2})\s*[^\w]*$")
URLISH_TAIL = re.compile(r"(://|@|^www\.)")
OWNER = "Phone owner (screenshot)"


def _tesseract():
    import pytesseract
    cmd = os.environ.get("CYBERTRACE_TESSERACT_CMD")
    if cmd:
        pytesseract.pytesseract.tesseract_cmd = cmd
    return pytesseract


def unavailable() -> str | None:
    """Why OCR can't run on this machine, or None if it can."""
    try:
        _tesseract().get_tesseract_version()
    except ImportError:
        return "screenshot OCR needs the pytesseract package (pip install pytesseract)"
    except Exception:
        return ("screenshot OCR needs the Tesseract program; install it and set CYBERTRACE_TESSERACT_CMD "
                "to tesseract.exe if it is not on PATH")
    return None


def _ocr_lines(img, lang: str) -> list[dict]:
    pt = _tesseract()
    data = pt.image_to_data(img, lang=lang, config="--psm 4", output_type=pt.Output.DICT)
    lines: dict[tuple, dict] = {}
    for i, word in enumerate(data["text"]):
        word = (word or "").strip()
        conf = float(data["conf"][i])
        if not word or conf < 0:
            continue
        key = (data["block_num"][i], data["par_num"][i], data["line_num"][i])
        x0, y0 = data["left"][i], data["top"][i]
        x1, y1 = x0 + data["width"][i], y0 + data["height"][i]
        ln = lines.setdefault(key, {"words": [], "confs": [], "bbox": [x0, y0, x1, y1]})
        ln["words"].append(word)
        ln["confs"].append(conf)
        b = ln["bbox"]
        ln["bbox"] = [min(b[0], x0), min(b[1], y0), max(b[2], x1), max(b[3], y1)]
    out = [{"text": " ".join(v["words"]), "confs": v["confs"], "bbox": v["bbox"]} for v in lines.values()]
    out.sort(key=lambda l: (l["bbox"][1], l["bbox"][0]))
    return out


def _parse_date(text: str) -> datetime | None:
    from dateutil import parser as dateparser
    if not re.search(r"\d{4}", text) or not re.search(r"[A-Za-z]{3}|\d{1,2}/\d{1,2}/", text):
        return None
    try:
        return dateparser.parse(text, dayfirst=True)
    except (ValueError, OverflowError):
        return None


URL_CONTINUATION = re.compile(r"^[\w.\-/?=&%#@~+]+$")


def _join(lines: list[str]) -> str:
    """Join OCR lines of one bubble. A URL / e-mail / UPI ID broken across lines
    is re-joined without a space when the break is inside the identifier: the
    line ends on a typical break character, or the next line starts with an
    identifier fragment (contains . / ? = & or @ and no spaces)."""
    out = ""
    for ln in lines:
        if not out:
            out = ln
            continue
        last = out.rsplit(" ", 1)[-1]
        first = ln.split(" ", 1)[0]
        urlish = bool(URLISH_TAIL.search(last))
        broken = last.endswith(("-", "/", "_", "=", "&", "?", "@", "."))
        continues = bool(URL_CONTINUATION.match(first)) and any(c in first for c in "./?=&@")
        if urlish and (broken and not last.endswith(".") or continues):
            out += ln
        else:
            out += " " + ln
    return out


def fix_ocr_text(text: str) -> str:
    """Safe post-OCR corrections. '|' is not a valid character in a URL, e-mail or
    UPI ID, so inside such tokens it is the letter l; on its own it is the word I.
    (Ambiguous swaps such as o/0 are left alone: both are valid in identifiers.)"""
    def tok(m: re.Match) -> str:
        t = m.group(0)
        if t == "|":
            return "I"
        if "@" in t or "://" in t or t.startswith("www."):
            return t.replace("|", "l")
        return t
    return re.sub(r"\S+", tok, text)


def _time(text: str) -> tuple[int, int] | None:
    m = TIME_LINE_RE.match(text.replace(" ", " "))
    if not m:
        return None
    if m.group(1):
        hh, mm, ap = int(m.group(1)), int(m.group(2)), m.group(3).lower()
        return hh % 12 + (12 if ap == "p" else 0), mm
    return int(m.group(4)), int(m.group(5))


def parse(path: Path, source_name: str = "", *, enlarge_below: int | None = None) -> list[DraftEvent]:
    from PIL import Image

    lang = os.environ.get("CYBERTRACE_OCR_LANG", "eng")
    if enlarge_below is None:
        enlarge_below = int(os.environ.get("CYBERTRACE_OCR_ENLARGE_BELOW", "500"))
    try:
        with Image.open(path) as im:
            if im.size[0] * im.size[1] > MAX_PIXELS:
                raise UnsupportedEvidence(f"image is {im.size[0]}x{im.size[1]} pixels, too large for a screenshot")
            img = im.convert("RGB")
    except UnsupportedEvidence:
        raise
    except (OSError, ValueError, Image.DecompressionBombError) as exc:
        raise UnsupportedEvidence(f"the image could not be read; it may be damaged or truncated ({exc})") from exc
    orig_w, orig_h = img.size
    scale = 1.0
    preprocess = None
    if enlarge_below and orig_w < enlarge_below:
        scale = 2.0
        img = img.resize((orig_w * 2, orig_h * 2), Image.LANCZOS)
        preprocess = f"enlarged 2x (from {orig_w} px wide) before OCR"
    width, height = img.size
    lines = _ocr_lines(img, lang)
    for ln in lines:  # keep boxes in the original image's coordinates
        ln["orig_bbox"] = [round(v / scale) for v in ln["bbox"]]
    engine = f"tesseract {_tesseract().get_tesseract_version()}"
    if not lines:
        return []

    contact = None
    if lines[0]["bbox"][1] < 0.16 * width and not _time(lines[0]["text"]):
        contact = lines.pop(0)["text"].strip()

    events: list[DraftEvent] = []
    current_date: datetime | None = None
    bubble: list[dict] = []
    has_structure = False

    def ocr_meta(items):
        confs = [c for it in items for c in it["confs"]]
        return {"engine": engine, "lang": lang, "mean_conf": round(statistics.mean(confs), 1) if confs else None,
                "min_conf": round(min(confs), 1) if confs else None, "preprocess": preprocess}

    def bbox_of(items):
        boxes = [i.get("orig_bbox", i["bbox"]) for i in items]
        return [min(b[0] for b in boxes), min(b[1] for b in boxes), max(b[2] for b in boxes), max(b[3] for b in boxes)]

    for ln in lines:
        x0, _, x1, _ = ln["bbox"]
        centred = abs((x0 + x1) / 2 - width / 2) < 0.08 * width
        if not bubble and centred:
            d = _parse_date(ln["text"])
            if d:
                current_date = d
                has_structure = True
                continue
        t = _time(ln["text"])
        if t is None:
            bubble.append(ln)
            continue
        has_structure = True
        if not bubble:
            continue
        box = bbox_of(bubble + [ln])
        side = "left" if bubble[0]["bbox"][0] < 0.12 * width else "right"
        text = fix_ocr_text(_join([b["text"] for b in bubble]))
        ts = current_date.replace(hour=t[0], minute=t[1], second=0, microsecond=0) if current_date else None
        actor = (contact or "Contact (screenshot)") if side == "left" else OWNER
        extra = []
        if side == "left" and contact:
            pm = PHONE_RE.search(contact)
            if pm and normalize_phone(pm.group(0)):
                extra.append({"type": "phone", "value": normalize_phone(pm.group(0)), "raw": pm.group(0),
                              "start": pm.start(), "end": pm.end(), "field": "actor"})
        events.append(DraftEvent(
            timestamp=ts,
            timestamp_original=(f"{current_date.strftime('%d %b %Y')} {ln['text'].strip()}" if current_date
                                else ln["text"].strip()),
            actor=actor,
            action="message",
            text=text,
            locator={"bubble": len(events) + 1, "bbox": box, "side": side},
            time_precision="minute",
            attributes={"platform": "chat_screenshot", "contact": contact, "ocr": ocr_meta(bubble + [ln]),
                        "image_size": [orig_w, orig_h]},
            extra_entities=extra,
        ))
        bubble = []

    if not has_structure:
        all_items = ([{"text": contact, "confs": [], "bbox": [0, 0, width, 0]}] if contact else []) + lines
        text = "\n".join(i["text"] for i in all_items if i["text"])
        return [DraftEvent(timestamp=None, timestamp_original=None, actor=None, action="image_text", text=text,
                           locator={"bbox": [0, 0, orig_w, orig_h]}, time_precision="second",
                           attributes={"platform": "image", "ocr": ocr_meta(lines), "image_size": [orig_w, orig_h]})]
    return events
