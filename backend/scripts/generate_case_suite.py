"""Generate the synthetic evaluation suite: 12 varied cases with answer keys.

Each case is a folder under tests/fixtures/synthetic/suite/ with its evidence
files and a ground_truth.json. Everything is invented: .test domains can never
be real, IPs come from documentation ranges, and names/numbers are fake.

What varies between cases
  scam type     KYC update (SBI / HDFC / Paytm), electricity disconnection,
                order refund, lottery
  chat export   Android 12 h / 24 h, iPhone, US month-first, or a screenshot (OCR)
  statements    SBI-style CSV, HDFC-style XLSX, ICICI-style CSV with times,
                SBI-style PDF, Axis-style CSV newest-first
  payees        1 to 3 UPI IDs; noise transactions; a decoy merchant UPI ID
                that legitimately appears in two files
  number format the fraud number written differently in different files
  benign cases  two cases with no fraud, one of them deliberately tricky

Planted problems (recorded as expected_conflicts / expected_gaps)
  gap               fraudster goes silent overnight and resumes next morning
  out_of_order      two lines of a chat export swapped (edited export)
  email_date_after_received   forged e-mail Date header
  timezone_mismatch friend's export in UTC, containing a forwarded copy of the lure

The answer key records every identifier written into every file (the
"registry"), so expected cross-file links are exact.

Usage (from backend/):  python scripts/generate_case_suite.py [out_dir]
"""
from __future__ import annotations

import io
import json
import random
import re
import sys
import textwrap
import zipfile
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from email import policy
from email.message import EmailMessage
from itertools import combinations
from pathlib import Path

IST = timezone(timedelta(hours=5, minutes=30))
NNBSP = "\u202f"
LRM = "\u200e"
FIXED_ZIP_TIME = (2026, 11, 1, 9, 0, 0)
FONT_PATHS = ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "C:/Windows/Fonts/arial.ttf",
              "/Library/Fonts/Arial.ttf", "/System/Library/Fonts/Supplemental/Arial.ttf")


def utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def money(x) -> str:
    return f"{Decimal(x):,.2f}"


def indian(x) -> str:
    """49999 -> 49,999 ; 125000 -> 1,25,000"""
    s = str(int(x))
    if len(s) <= 3:
        return s
    head, tail = s[:-3], s[-3:]
    head = re.sub(r"(\d)(?=(\d\d)+$)", r"\1,", head)
    return f"{head},{tail}"


def phone_forms(digits10: str) -> dict:
    return {"plus_spaced": f"+91 {digits10[:5]} {digits10[5:]}", "plus_dash": f"+91-{digits10}",
            "zero": f"0{digits10}", "bare_spaced": f"{digits10[:5]} {digits10[5:]}", "bare": digits10}


# ======================================================================= case
class Case:
    def __init__(self, name: str, out: Path, seed: int, summary: str, benign: bool = False):
        self.name, self.dir, self.rng = name, out / name, random.Random(seed)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.summary, self.benign = summary, benign
        self.files: dict[str, str] = {}
        self.registry: dict[tuple[str, str], set[str]] = {}
        self.steps: list[dict] = []
        self.conflicts: list[dict] = []
        self.gaps: list[dict] = []
        self.payees: dict[str, Decimal] = {}
        self.ocr_files: list[str] = []
        self.ocr_expected: dict[str, dict] = {}
        self.notes: list[str] = []

    def reg(self, fname: str, etype: str, value: str) -> None:
        self.registry.setdefault((etype, value), set()).add(fname)

    def step(self, seq: float, fname: str, locator: dict, action: str, shown: datetime | None,
             precision: str, description: str, true_time: datetime | None = None, **extra) -> None:
        s = {"seq": seq, "file": fname, "locator": locator, "action": action,
             "timestamp_utc": utc(shown) if shown else None, "time_precision": precision,
             "description": description, **extra}
        if true_time is not None:
            s["true_timestamp_utc"] = utc(true_time)
        self.steps.append(s)

    def write_truth(self) -> None:
        key_entities = [{"type": t, "value": v, "appears_in": sorted(fs)}
                        for (t, v), fs in sorted(self.registry.items())]
        links = [{"entity_type": e["type"], "entity_value": e["value"], "source_a": a, "source_b": b}
                 for e in key_entities for a, b in combinations(e["appears_in"], 2)]
        steps = sorted(self.steps, key=lambda s: s["seq"])
        total = sum(self.payees.values(), Decimal("0"))
        truth = {
            "case": self.name, "summary": self.summary, "synthetic": True,
            "files": self.files,
            "key_entities": key_entities,
            "expected_cross_source_links": links,
            "story_steps": [{"step": i, **{k: v for k, v in s.items() if k != "seq"}}
                            for i, s in enumerate(steps, start=1)],
            "expected_conflicts": self.conflicts,
            "expected_gaps": self.gaps,
            "playbook": {"upi_fraud": {"matched": not self.benign, "payees": sorted(self.payees),
                                       "total_loss": f"{total:.2f}"}},
            "ocr_files": self.ocr_files,
            "ocr_expected": self.ocr_expected,
            "notes": self.notes,
        }
        (self.dir / "ground_truth.json").write_text(json.dumps(truth, indent=2, ensure_ascii=False) + "\n",
                                                   encoding="utf-8", newline="\n")


# ================================================================== e-mail
def write_email(c: Case, key: str, fname: str, *, sender: str, display: str, subject: str, body: str,
                sent: datetime, ip: str, reply_to: str | None = None, spf: str = "fail",
                forged_hours: int = 0, html_link: tuple[str, str] | None = None,
                body_entities: list[tuple[str, str]] = (), step: tuple | None = None) -> None:
    to = "victim@example.test"
    received = sent + timedelta(seconds=2)
    shown = sent + timedelta(hours=forged_hours)
    msg = EmailMessage()
    msg["Received"] = (f"from {sender.split('@')[1]} ({sender.split('@')[1]} [{ip}]) by mx.mailhost.test "
                       f"with ESMTP id {c.rng.randrange(10**6):06d}; "
                       f"{received.astimezone(timezone.utc).strftime('%a, %d %b %Y %H:%M:%S +0000')}")
    msg["Authentication-Results"] = f"mx.mailhost.test; spf={spf} smtp.mailfrom={sender.split('@')[1]}; dmarc={spf}"
    msg["From"] = f"{display} <{sender}>"
    msg["To"] = f"Customer <{to}>"
    if reply_to:
        msg["Reply-To"] = reply_to
    msg["Subject"] = subject
    msg["Date"] = shown.astimezone(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")
    msg["Message-ID"] = f"<{c.name}-{c.rng.randrange(10**6)}@{sender.split('@')[1]}>"
    msg.set_content(body)
    if html_link:
        href, shown_text = html_link
        html = "".join(f"<p>{line}</p>" for line in body.split("\n") if line and href not in line)
        html += f'<p>Click here: <a href="{href}">{shown_text}</a></p>'
        msg.add_alternative(f"<html><body>{html}</body></html>", subtype="html")
        msg.set_boundary(f"=={c.name}-boundary==")
    (c.dir / fname).write_bytes(msg.as_bytes(policy=policy.SMTP))
    c.files[key] = fname
    for t, v in [("email", sender), ("email", to), ("ipv4", ip)] + ([("email", reply_to)] if reply_to else []) \
            + list(body_entities):
        c.reg(fname, t, v)
    if forged_hours:
        c.conflicts.append({"type": "email_date_after_received", "files": [fname]})
        c.notes.append(f"{fname}: Date header forged {forged_hours} h later than server receipt")
    if step:
        seq, desc = step
        c.step(seq, fname, {}, "email_received", shown, "second", desc)


# =================================================================== chats
def chat_line(style: str, dt: datetime, who: str | None, msg: str) -> str:
    if style in ("android12", "us_mdy"):
        t = dt.strftime("%I:%M").lstrip("0") + NNBSP + dt.strftime("%p").lower()
        date = dt.strftime("%m/%d/%y") if style == "us_mdy" else dt.strftime("%d/%m/%y")
        return f"{date}, {t} - " + (f"{who}: {msg}" if who else msg)
    if style == "android24":
        return f"{dt.strftime('%d/%m/%Y')}, {dt.strftime('%H:%M')} - " + (f"{who}: {msg}" if who else msg)
    if style == "ios":
        t = dt.strftime("%I:%M:%S").lstrip("0") + " " + dt.strftime("%p")
        mark = LRM if msg.endswith("omitted") else ""
        return f"{mark}[{dt.strftime('%d/%m/%y')}, {t}] {who}: {mark}{msg}"
    raise ValueError(style)


def write_chat(c: Case, key: str, fname: str, style: str, messages: list[dict], *,
               shift: timedelta = timedelta(0), swap: tuple[int, int] | None = None) -> None:
    """messages: {t, who, text, step?: (seq, action, desc), entities?: [(type, value)]}.
    shift: displayed time = true time + shift (e.g. -5:30 for a phone set to UTC).
    swap: indexes of two adjacent single-line messages to swap in the file (edited export)."""
    order = list(range(len(messages)))
    if swap:
        i, j = swap
        order[i], order[j] = order[j], order[i]
    lines: list[str] = []
    precision = "second" if style == "ios" else "minute"
    for idx in order:
        m = messages[idx]
        first_line = len(lines) + 1
        parts = m["text"].split("\n")
        shown = m["t"] + shift
        lines.append(chat_line(style, shown, m.get("who"), parts[0]))
        lines.extend(parts[1:])
        for t, v in m.get("entities", []):
            c.reg(fname, t, v)
        if m.get("step"):
            seq, action, desc = m["step"]
            c.step(seq, fname, {"line_start": first_line}, action, shown.replace(tzinfo=IST) if shift else shown,
                   precision, desc)
    newline = "\r\n" if style == "ios" else "\n"
    (c.dir / fname).write_bytes((newline.join(lines) + newline).encode("utf-8"))
    c.files[key] = fname
    if swap:
        c.conflicts.append({"type": "out_of_order", "files": [fname]})
        c.notes.append(f"{fname}: two lines swapped (edited export)")


def _font(size: int):
    from PIL import ImageFont
    for p in FONT_PATHS:
        if Path(p).exists():
            return ImageFont.truetype(p, size)
    return ImageFont.load_default(size=size)


def write_screenshot(c: Case, key: str, fname: str, contact: str, messages: list[dict]) -> None:
    """WhatsApp-style screenshot from the victim's phone: left = contact, right = owner."""
    from PIL import Image, ImageDraw

    width = 720
    f, fs, fb = _font(26), _font(19), _font(28)
    day = messages[0]["t"]
    y = 190
    layout = []
    for m in messages:
        lines = []
        for para in m["text"].split("\n"):
            lines += textwrap.wrap(para, 34, break_on_hyphens=True) or [""]
        h = 22 + 34 * len(lines) + 26
        layout.append((m, lines, y, h))
        y += h + 18
    im = Image.new("RGB", (width, y + 40), (236, 229, 221))
    d = ImageDraw.Draw(im)
    d.rectangle((0, 0, width, 110), fill=(7, 94, 84))
    d.text((30, 36), contact, font=fb, fill="white")
    label = day.strftime("%d %B %Y").lstrip("0")
    tw = d.textlength(label, font=fs)
    d.rounded_rectangle(((width - tw) / 2 - 16, 130, (width + tw) / 2 + 16, 168), 10, fill=(225, 243, 251))
    d.text(((width - tw) / 2, 138), label, font=fs, fill=(60, 60, 60))
    for n, (m, lines, y0, h) in enumerate(layout, start=1):
        t = m["t"].strftime("%I:%M").lstrip("0") + " " + m["t"].strftime("%p").lower()
        bw = max(max(d.textlength(l, font=f) for l in lines), d.textlength(t, font=fs) + 10) + 36
        left = m["who"] != "owner"
        x0 = 24 if left else width - 24 - bw
        d.rounded_rectangle((x0, y0, x0 + bw, y0 + h), 14, fill=(255, 255, 255) if left else (220, 248, 198))
        for i, line in enumerate(lines):
            d.text((x0 + 18, y0 + 14 + 34 * i), line, font=f, fill=(20, 20, 20))
        d.text((x0 + bw - 14 - d.textlength(t, font=fs), y0 + h - 30), t, font=fs, fill=(110, 110, 110))
        for et, v in m.get("entities", []):
            c.reg(fname, et, v)
        if m.get("step"):
            seq, action, desc = m["step"]
            c.step(seq, fname, {"bubble": n}, action, m["t"], "minute", desc)
    im.save(c.dir / fname, optimize=False)
    c.files[key] = fname
    c.ocr_files.append(fname)
    c.ocr_expected[fname] = {"bubbles": len(messages),
                             "times": [m["t"].strftime("%H:%M") for m in messages]}


# ============================================================== statements
MERCHANTS = [("SWIGGY", "swiggy@ybl"), ("ZOMATO", "zomato@hdfcbank"), ("RAJ STORES", "rajstores@oksbi"),
             ("BIGBASKET", "bigbasket@icici"), ("IRCTC", "irctc@sbi"), ("JIO PREPAID", "jiorecharge@paytm"),
             ("MEDPLUS", "medplus@ybl"), ("UBER", "uber@axisbank"), ("DMART", "dmart@okhdfcbank")]
BANK_CODES = {"ybl": ("YESB", "YESB0000001"), "okaxis": ("UTIB", "UTIB0000123"), "paytm": ("PYTM", "PYTM0123456"),
              "oksbi": ("SBIN", "SBIN0000456"), "okicici": ("ICIC", "ICIC0000789"), "axl": ("UTIB", "UTIB0000123"),
              "ibl": ("ICIC", "ICIC0000789"), "hdfcbank": ("HDFC", "HDFC0000222"), "icici": ("ICIC", "ICIC0000789"),
              "sbi": ("SBIN", "SBIN0000456"), "axisbank": ("UTIB", "UTIB0000123"), "okhdfcbank": ("HDFC", "HDFC0000222")}


def upi_ref(c: Case) -> str:
    return "4" + "".join(str(c.rng.randrange(10)) for _ in range(11))


def build_rows(c: Case, fname: str, txns: list[dict], *, start_balance: Decimal) -> list[dict]:
    """txns: {t (IST datetime), name, vpa, amount, dir: 'DR'|'CR', fraud: bool, step?: (seq, desc)} ->
    rows with narration / ref; registers entities."""
    rows = []
    bal = start_balance
    for tx in sorted(txns, key=lambda x: x["t"]):
        ref = upi_ref(c)
        bal += (-1 if tx["dir"] == "DR" else 1) * Decimal(tx["amount"])
        rows.append({**tx, "ref": ref, "balance": bal})
        c.reg(fname, "upi", tx["vpa"])
        c.reg(fname, "upi_ref", ref)
    return rows


def _mark_steps(c: Case, fname: str, rows: list[dict], locs: list[dict], precision: str) -> None:
    for r, loc in zip(rows, locs):
        if r.get("step"):
            seq, desc = r["step"]
            shown = r["t"] if precision != "date" else r["t"].replace(hour=0, minute=0, second=0)
            c.step(seq, fname, loc, "debit", shown, precision, desc, true_time=r["t"] if precision == "date" else None,
                   amount=f"{Decimal(r['amount']):.2f}", upi_ref=r["ref"])


def write_sbi_csv(c: Case, key: str, fname: str, txns: list[dict]) -> None:
    rows = build_rows(c, fname, txns, start_balance=Decimal("84210.50"))
    lines = ["Account Name       :,TEST USER", "Account Number     :,XXXXXXXX1234", "IFS Code           :,SBIN0001234",
             "", "Txn Date,Value Date,Description,Ref No./Cheque No.,Debit,Credit,Balance"]
    locs = []
    for r in rows:
        d = r["t"].strftime("%d %b %Y")
        code = BANK_CODES.get(r["vpa"].split("@")[1], ("SBIN", ""))[0]
        narr = f"UPI/{r['dir']}/{r['ref']}/{r['name']}/{code}/{r['vpa']}/Payment"
        dr = f'"{money(r["amount"])}"' if r["dir"] == "DR" else ""
        cr = f'"{money(r["amount"])}"' if r["dir"] == "CR" else ""
        lines.append(f'{d},{d},{narr},TRANSFER,{dr},{cr},"{money(r["balance"])}"')
        locs.append({"line_start": len(lines)})
    lines += ["", "**This is a computer generated statement."]
    (c.dir / fname).write_bytes(("\r\n".join(lines) + "\r\n").encode("utf-8"))
    c.files[key] = fname
    _mark_steps(c, fname, rows, locs, "date")


def write_axis_newest_first(c: Case, key: str, fname: str, txns: list[dict]) -> None:
    rows = build_rows(c, fname, txns, start_balance=Decimal("40250.00"))
    lines = ["Name :,TEST USER", "Account No :,XXXXXXXX9012", "",
             "Tran Date,CHQNO,PARTICULARS,DR,CR,BAL,SOL"]
    body = []
    for r in reversed(rows):  # newest first
        d = r["t"].strftime("%d-%m-%Y")
        narr = f"UPI/{r['dir']}/{r['ref']}/{r['name']}/{BANK_CODES.get(r['vpa'].split('@')[1], ('UTIB', ''))[0]}/{r['vpa']}/UPI"
        dr = money(r["amount"]) if r["dir"] == "DR" else ""
        cr = money(r["amount"]) if r["dir"] == "CR" else ""
        body.append((r, f'{d},,{narr},"{dr}","{cr}","{money(r["balance"])}",4012'))
    locs = {}
    for r, line in body:
        lines.append(line)
        locs[id(r)] = {"line_start": len(lines)}
    (c.dir / fname).write_bytes(("\r\n".join(lines) + "\r\n").encode("utf-8"))
    c.files[key] = fname
    _mark_steps(c, fname, rows, [locs[id(r)] for r in rows], "date")


def write_icici_timed(c: Case, key: str, fname: str, txns: list[dict]) -> None:
    rows = build_rows(c, fname, txns, start_balance=Decimal("61000.00"))
    lines = ["Account Number,XXXXXXXX3456", "Transaction Date,Transaction Remarks,Amount (INR),Dr/Cr,Balance (INR)"]
    locs = []
    for r in rows:
        narr = f"UPI/{r['dir']}/{r['ref']}/{r['name']}/{BANK_CODES.get(r['vpa'].split('@')[1], ('ICIC', ''))[0]}/{r['vpa']}/Pay"
        lines.append(f'{r["t"].strftime("%d/%m/%Y %H:%M")},{narr},"{money(r["amount"])}",{r["dir"]},"{money(r["balance"])}"')
        locs.append({"line_start": len(lines)})
    (c.dir / fname).write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    c.files[key] = fname
    _mark_steps(c, fname, rows, locs, "minute")


def write_hdfc_xlsx(c: Case, key: str, fname: str, txns: list[dict]) -> None:
    from openpyxl import Workbook

    rows = build_rows(c, fname, txns, start_balance=Decimal("31000.00"))
    wb = Workbook()
    ws = wb.active
    ws.title = "Statement"
    for r in (["HDFC BANK Ltd."], ["Account Name", "TEST USER"], ["Account No", "XXXXXXXX5678"], []):
        ws.append(r)
    ws.append(["Date", "Narration", "Chq./Ref.No.", "Value Dt", "Withdrawal Amt.", "Deposit Amt.", "Closing Balance"])
    locs = []
    for r in rows:
        d = r["t"].strftime("%d/%m/%y")
        ifsc = BANK_CODES.get(r["vpa"].split("@")[1], ("HDFC", "HDFC0000222"))[1] or "HDFC0000222"
        c.reg(fname, "ifsc", ifsc)
        narr = f"UPI-{r['name']}-{r['vpa']}-{ifsc}-{r['ref']}-PAYMENT"
        amt = float(r["amount"])
        ws.append([d, narr, f"0000{r['ref']}", d, amt if r["dir"] == "DR" else None,
                   amt if r["dir"] == "CR" else None, float(r["balance"])])
        locs.append({"row": ws.max_row})
    buf = io.BytesIO()
    wb.properties.created = wb.properties.modified = datetime(*FIXED_ZIP_TIME)
    wb.save(buf)
    with zipfile.ZipFile(io.BytesIO(buf.getvalue())) as src, \
            zipfile.ZipFile(c.dir / fname, "w", zipfile.ZIP_DEFLATED) as dst:
        for item in src.infolist():
            info = zipfile.ZipInfo(item.filename, date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            data = src.read(item.filename)
            if item.filename == "docProps/core.xml":
                data = re.sub(rb"(<dcterms:modified[^>]*>)[^<]*", rb"\g<1>2026-11-01T09:00:00Z", data)
            dst.writestr(info, data)
    c.files[key] = fname
    _mark_steps(c, fname, rows, locs, "date")


def write_sbi_pdf(c: Case, key: str, fname: str, txns: list[dict]) -> None:
    from reportlab import rl_config
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    rl_config.invariant = 1
    rows = build_rows(c, fname, txns, start_balance=Decimal("52000.00"))
    ss = getSampleStyleSheet()
    small = ss["Normal"].clone("small", fontSize=7, leading=8.5)
    head = [Paragraph("Account Name : TEST USER", ss["Normal"]),
            Paragraph("Account Number : XXXXXXXX7788", ss["Normal"]), Spacer(1, 8)]
    data = [["Txn Date", "Value Date", "Description", "Ref No.", "Debit", "Credit", "Balance"]]
    for r in rows:
        d = r["t"].strftime("%d %b %Y")
        code = BANK_CODES.get(r["vpa"].split("@")[1], ("SBIN", ""))[0]
        narr = f"UPI/{r['dir']}/{r['ref']}/{r['name']}/{code}/{r['vpa']}/Payment"
        data.append([d, d, Paragraph(narr, small), "TRANSFER", money(r["amount"]) if r["dir"] == "DR" else "",
                     money(r["amount"]) if r["dir"] == "CR" else "", money(r["balance"])])
    t = Table(data, colWidths=[52, 52, 190, 52, 52, 52, 60], repeatRows=1)
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.grey), ("FONTSIZE", (0, 0), (-1, -1), 7),
                           ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    SimpleDocTemplate(str(c.dir / fname), pagesize=A4, title="Account statement (synthetic)",
                      author="CyberTrace test generator").build(head + [t])
    c.files[key] = fname
    _mark_steps(c, fname, rows, [{"page": 1, "row": i + 2} for i in range(len(rows))], "date")


STATEMENT_WRITERS = {"sbi_csv": (write_sbi_csv, "sbi_statement.csv"),
                     "axis_newest_first": (write_axis_newest_first, "axis_statement.csv"),
                     "icici_timed": (write_icici_timed, "icici_statement.csv"),
                     "hdfc_xlsx": (write_hdfc_xlsx, "hdfc_statement.xlsx"),
                     "sbi_pdf": (write_sbi_pdf, "sbi_statement.pdf")}


def noise(c: Case, base: datetime, n: int, exclude: set[str] = frozenset()) -> list[dict]:
    pool = [m for m in MERCHANTS if m[1] not in exclude]
    out = []
    for _ in range(n):
        name, vpa = c.rng.choice(pool)
        day = base - timedelta(days=c.rng.randrange(2, 25), hours=c.rng.randrange(0, 8), minutes=c.rng.randrange(60))
        out.append({"t": day, "name": name, "vpa": vpa, "amount": str(c.rng.choice([120, 249, 420, 899, 1250, 2300])),
                    "dir": "DR"})
    return out


# ================================================================ scenarios
SCAMS = {
    "kyc_sbi": {"brand": "SBI", "domain": "sbi-kyc-verify.test", "path": "update?id=",
                "lure": "Dear Customer,\nYour SBI account KYC is pending and will be BLOCKED today.\nUpdate immediately: {url}",
                "email_subject": "URGENT: Your SBI account KYC is suspended", "display": "SBI Alerts",
                "shown": "https://www.onlinesbi.sbi/kyc"},
    "kyc_hdfc": {"brand": "HDFC", "domain": "hdfc-netbanking-kyc.test", "path": "login?ref=",
                 "lure": "Dear HDFC customer, your NetBanking will be blocked today due to pending KYC. Verify now: {url}",
                 "email_subject": "HDFC Bank: KYC verification pending", "display": "HDFC Bank",
                 "shown": "https://netbanking.hdfcbank.com"},
    "kyc_paytm": {"brand": "Paytm", "domain": "paytm-kyc-update.test", "path": "kyc?u=",
                  "lure": "Paytm KYC expired. Your wallet will be blocked in 24 hrs. Complete KYC at {url}",
                  "email_subject": "Paytm wallet KYC expired", "display": "Paytm Care", "shown": "https://paytm.com/kyc"},
    "electricity": {"brand": None, "domain": "bijli-bill-update.test", "path": "pay?c=",
                    "lure": "Dear consumer, your electricity connection will be disconnected tonight because last month "
                            "bill is not updated. Pay immediately at {url} or call our officer",
                    "email_subject": "Electricity disconnection notice", "display": "Power Distribution Dept",
                    "shown": "Pay bill"},
    "refund": {"brand": None, "domain": "refund-claim-desk.test", "path": "claim?o=",
               "lure": "Dear customer, refund for your cancelled order is approved. Customer care will help you "
                       "receive it. Verify your account at {url}",
               "email_subject": "Your refund is approved", "display": "Customer Care", "shown": "Claim refund"},
    "lottery": {"brand": None, "domain": None, "path": None,
                "lure": "Congratulations! Your number won Rs 25,00,000 in the KBC lottery. To claim the prize "
                        "call our manager on {phone}",
                "email_subject": None, "display": None, "shown": None},
}


def fraud_case(name: str, out: Path, seed: int, *, scam: str, chat_style: str, statements: list[str],
               n_payees: int, email: bool = True, forged: bool = False, gap: bool = False, swap: bool = False,
               tz_friend: bool = False, friend: str | None = "android12", fraud_screenshot: bool = False,
               decoy: bool = False, amount_mentions: bool = True) -> Case:
    sc = SCAMS[scam]
    c = Case(name, out, seed, f"{scam} scam, {n_payees} payee(s), chat={chat_style if not fraud_screenshot else 'screenshot'}, "
                              f"statements={'+'.join(statements)}")
    rng = c.rng
    digits = rng.choice(["7", "8", "9"]) + "0000" + f"{rng.randrange(10**5):05d}"
    forms = phone_forms(digits)
    fraud_phone = "+91" + digits
    victim = rng.choice(["Ananya", "Rohit", "Meera", "Arjun", "Kavya", "Imran"])
    friend_name = rng.choice(["Ravi Kumar", "Sneha", "Vikram", "Fatima"])
    url = f"https://{sc['domain']}/{sc['path']}{rng.randrange(10**4, 10**5)}" if sc["domain"] else None
    handles = ["ybl", "okaxis", "paytm", "ibl", "axl"]
    payees = [f"{w}{rng.randrange(10, 99)}@{handles[(seed + i) % len(handles)]}"
              for i, w in enumerate(rng.sample(["kyc.verify", "secure.refund", "bill.desk", "claim.help",
                                                "verify.team", "refund.cell"], n_payees))]
    amounts = [rng.choice([9999, 19500, 24999, 49999, 74000, 15000]) for _ in payees]
    day = datetime(2026, rng.choice([9, 10, 11]), rng.randrange(13, 28), 19, rng.randrange(0, 20), tzinfo=IST)

    # ---------------------------------------------------------------- e-mail
    if email and sc["email_subject"]:
        sent = day - timedelta(days=1, hours=8, minutes=rng.randrange(60))
        body = (f"Dear Customer,\n\n{sc['lure'].format(url=url, phone=forms['plus_spaced']).split(chr(10))[-1]}\n\n"
                f"For help call {forms['plus_dash']}.\n\nRegards,\n{sc['display']}\n")
        write_email(c, "email", "alert_email.eml", sender=f"alerts@{sc['domain']}", display=sc["display"],
                    subject=sc["email_subject"], body=body, sent=sent, ip=f"203.0.113.{rng.randrange(2, 250)}",
                    reply_to=f"desk{rng.randrange(10, 99)}@mailbox.test", forged_hours=3 if forged else 0,
                    html_link=(url, sc["shown"]), body_entities=[("url", url), ("phone", fraud_phone)],
                    step=(1, "Phishing e-mail received"))

    # ----------------------------------------------------------- fraud chat
    t = day
    msgs: list[dict] = []
    def m(dt, who, text, step=None, entities=()):
        msgs.append({"t": dt, "who": who, "text": text, "step": step, "entities": list(entities)})
    lure = sc["lure"].format(url=url, phone=forms["bare_spaced"])
    lure_ents = [("url", url)] if url else [("phone", fraud_phone)]
    contact = forms["plus_spaced"]
    sender = contact if not fraud_screenshot else "contact"
    me = victim if not fraud_screenshot else "owner"
    actor_phone = [("phone", fraud_phone)]
    m(t, sender, lure, (2, "message", "Lure message"), lure_ents + actor_phone)
    t += timedelta(minutes=2)
    m(t, me, "Is this genuine? I did not get any notice before", None)
    t += timedelta(minutes=1)
    m(t, sender, "Sir/Madam this is final notice. Do it fast", None, actor_phone)
    if scam.startswith("kyc") or scam == "refund":
        t += timedelta(minutes=3)
        m(t, me, "ok i opened the link and entered details", (3, "message", "Victim opens link"))
        t += timedelta(minutes=1)
        m(t, sender, "Share the OTP received on your mobile to complete verification",
          (4, "message", "Fraudster asks for OTP"), actor_phone)
        t += timedelta(minutes=1)
        m(t, me, f"{rng.randrange(10**5, 10**6)}", (5, "message", "Victim shares OTP"))
    txns_by_stmt: dict[str, list[dict]] = {s: [] for s in statements}
    seq = 6.0
    for i, (vpa, amt) in enumerate(zip(payees, amounts)):
        if gap and i == 1:
            t = (t + timedelta(days=1)).replace(hour=9, minute=rng.randrange(5, 40))
            c.gaps.append({"file": "fraud_chat"})
        else:
            t += timedelta(minutes=rng.randrange(2, 6))
        text = (f"Pay refundable verification fee to {vpa}. It will be returned in 24 hrs" if i == 0 else
                f"Transaction failed due to server. Pay again from another bank to {vpa} for refund")
        m(t, sender, text, (seq, "message", f"Fraudster gives UPI ID {i + 1}"), [("upi", vpa)] + actor_phone)
        paid = t + timedelta(minutes=rng.randrange(2, 5))
        stmt = statements[i % len(statements)]
        txns_by_stmt[stmt].append({"t": paid, "name": vpa.split("@")[0].replace(".", " ").upper()[:12],
                                   "vpa": vpa, "amount": str(amt), "dir": "DR",
                                   "step": (seq + 0.5, f"Rs {indian(amt)} debited to {vpa}")})
        c.payees[vpa] = c.payees.get(vpa, Decimal(0)) + Decimal(amt)
        t = paid + timedelta(minutes=rng.randrange(2, 5))
        if amount_mentions:
            m(t, me, f"Rs {indian(amt)} got debited!! what is this", (seq + 0.7, "message", "Victim notices debit"))
        else:
            m(t, me, "done. now what", None)
        seq += 1
    t += timedelta(minutes=1)
    msgs.append({"t": t, "who": sender, "text": "This message was deleted", "step": (seq, "message_deleted", "Fraudster deletes a message"),
                 "entities": actor_phone, "action": "message_deleted"})
    t += timedelta(minutes=6)
    m(t, me, "hello??", None)
    fraud_file_key = "fraud_chat"
    if fraud_screenshot:
        for x in msgs:  # screenshots show the number only in the top bar
            x["entities"] = [e for e in x["entities"] if e != ("phone", fraud_phone)]
            if x["who"] == "contact":
                x["entities"].append(("phone", fraud_phone))
        msgs = [x for x in msgs if x["text"] != "This message was deleted"]  # keep the shot simple
        write_screenshot(c, fraud_file_key, "fraud_chat_screenshot.png", contact, msgs)
    else:
        swap_at = None
        if swap:
            swap_at = (1, 2)  # "Is this genuine?" <-> "final notice"
        write_chat(c, fraud_file_key, f"WhatsApp Chat with {contact}.txt", chat_style, msgs, swap=swap_at)
    if gap:
        for g in c.gaps:
            if g["file"] == "fraud_chat":
                g["file"] = c.files[fraud_file_key]

    # ------------------------------------------------------------- statements
    decoy_vpa = rng.choice(MERCHANTS)[1] if decoy else None
    for stmt, tx in txns_by_stmt.items():
        n = rng.randrange(3, 7)
        extra = noise(c, day, n, exclude={decoy_vpa} if decoy_vpa else set())
        if decoy_vpa and stmt == statements[0]:
            name = next(nm for nm, v in MERCHANTS if v == decoy_vpa)
            extra.append({"t": day - timedelta(days=3, hours=2), "name": name, "vpa": decoy_vpa, "amount": "640", "dir": "DR"})
        extra.append({"t": day - timedelta(days=20), "name": "EMPLOYER PAYROLL", "vpa": "payroll@icici",
                      "amount": "45000", "dir": "CR"})
        writer, fname = STATEMENT_WRITERS[stmt]
        writer(c, stmt, fname, tx + extra)

    # ------------------------------------------------------------ friend chat
    if friend:
        f_t = t + timedelta(minutes=rng.randrange(40, 120))
        fm: list[dict] = []
        shift = timedelta(hours=-5, minutes=-30) if tz_friend else timedelta(0)
        if tz_friend:
            fm.append({"t": day + timedelta(minutes=1), "who": victim, "text": lure, "entities": lure_ents})
        fm.append({"t": f_t, "who": victim, "text": f"{friend_name.split()[0]} I think I got scammed",
                   "step": (50, "message", "Victim tells friend") if not tz_friend else None})
        fm.append({"t": f_t + timedelta(minutes=1), "who": victim,
                   "text": f"They took money to {' and '.join(payees)}" + (f" after I opened {url}" if url else ""),
                   "entities": [("upi", p) for p in payees] + ([("url", url)] if url else [])})
        fm.append({"t": f_t + timedelta(minutes=2), "who": friend_name, "text": "Call 1930 immediately and report it online"})
        fm.append({"t": f_t + timedelta(minutes=4), "who": victim, "text": f"Number was {forms['zero']}",
                   "entities": [("phone", fraud_phone)]})
        if decoy_vpa:
            fm.append({"t": f_t + timedelta(minutes=6), "who": friend_name,
                       "text": f"Also check your other payments, like the one to {decoy_vpa} last week",
                       "entities": [("upi", decoy_vpa)]})
        if friend == "screenshot":
            for x in fm:
                x["who"] = "owner" if x["who"] == victim else "friend"
            write_screenshot(c, "friend_chat", "friend_chat_screenshot.png", friend_name, fm)
        else:
            write_chat(c, "friend_chat", f"WhatsApp Chat - {friend_name}.txt", friend, fm, shift=shift)
        if tz_friend and gap:
            # the forwarded lure (evening) and the chat with the friend (next day) are hours apart
            c.gaps.append({"file": c.files["friend_chat"]})
        if tz_friend:
            c.conflicts.append({"type": "timezone_mismatch", "files": sorted([c.files[fraud_file_key], c.files["friend_chat"]])})
            c.notes.append("friend's phone exported in UTC; it contains a forwarded copy of the lure")
    c.write_truth()
    return c


def benign_case(name: str, out: Path, seed: int, *, tricky: bool) -> Case:
    c = Case(name, out, seed, "benign: ordinary family chat, statement and newsletter" +
             (" (tricky: urgent wording, links and UPI requests)" if tricky else ""), benign=True)
    rng = c.rng
    day = datetime(2026, 10, rng.randrange(10, 25), 18, 0, tzinfo=IST)
    write_email(c, "email", "newsletter.eml", sender="news@shop-offers.test", display="Shop Offers",
                subject="Weekend sale: up to 40% off", spf="pass",
                body="Hello!\n\nOur weekend sale is live. See the deals at https://shop-offers.test/sale\n\nThanks",
                sent=day - timedelta(days=2), ip="198.51.100.20",
                body_entities=[("url", "https://shop-offers.test/sale")])
    friend_vpa = "priya.s@okicici"
    msgs = [
        {"t": day, "who": "Priya", "text": "Dinner was great yesterday! My share was 850"},
        {"t": day + timedelta(minutes=3), "who": "Me", "text": "Sure, sending now"},
        {"t": day + timedelta(minutes=4), "who": "Priya", "text": f"Send to {friend_vpa}", "entities": [("upi", friend_vpa)]},
        {"t": day + timedelta(minutes=9), "who": "Me", "text": "Done!"},
        {"t": day + timedelta(minutes=30), "who": "Priya", "text": "Also see this video https://videos.test/watch?v=abc12",
         "entities": [("url", "https://videos.test/watch?v=abc12")]},
    ]
    if tricky:
        msgs.append({"t": day + timedelta(minutes=35), "who": "Priya",
                     "text": "Please update the app immediately, old version has a bug https://appstore.test/app/91",
                     "entities": [("url", "https://appstore.test/app/91")]})
        msgs.append({"t": day + timedelta(minutes=38), "who": "Priya",
                     "text": "And verify your profile, it asks for a code, nothing to worry"})
        msgs.append({"t": day + timedelta(minutes=39), "who": "Me", "text": "ok 4521 done"})
    write_chat(c, "chat", "WhatsApp Chat with Priya.txt", "android12", msgs)
    txns = noise(c, day, 5) + [{"t": day + timedelta(minutes=8), "name": "PRIYA S", "vpa": friend_vpa, "amount": "850", "dir": "DR"},
                               {"t": day - timedelta(days=20), "name": "EMPLOYER PAYROLL", "vpa": "payroll@icici",
                                "amount": "45000", "dir": "CR"}]
    write_sbi_csv(c, "sbi_csv", "sbi_statement.csv", txns)
    c.write_truth()
    return c


SUITE = [
    ("s01", dict(scam="kyc_sbi", chat_style="android12", statements=["sbi_csv"], n_payees=1)),
    ("s02", dict(scam="electricity", chat_style="android24", statements=["icici_timed"], n_payees=2, email=False, gap=True)),
    ("s03", dict(scam="refund", chat_style="ios", statements=["hdfc_xlsx", "sbi_pdf"], n_payees=2, forged=True,
                 friend="screenshot")),
    ("s04", dict(scam="kyc_hdfc", chat_style="us_mdy", statements=["sbi_pdf"], n_payees=1, tz_friend=True)),
    ("s05", dict(scam="kyc_sbi", chat_style="android12", statements=["axis_newest_first"], n_payees=2, swap=True,
                 amount_mentions=False, friend="screenshot")),
    ("s06", dict(scam="lottery", chat_style="android12", statements=["sbi_csv"], n_payees=1, fraud_screenshot=True)),
    ("s07", dict(scam="kyc_paytm", chat_style="ios", statements=["icici_timed", "hdfc_xlsx"], n_payees=3,
                 friend="screenshot", decoy=True)),
    ("s10", dict(scam="refund", chat_style="android24", statements=["hdfc_xlsx", "sbi_csv"], n_payees=2, forged=True,
                 tz_friend=True, gap=True)),
    ("s11", dict(scam="electricity", chat_style="android12", statements=["sbi_csv"], n_payees=1, friend=None,
                 fraud_screenshot=True)),
    ("s12", dict(scam="kyc_sbi", chat_style="ios", statements=["sbi_pdf", "sbi_csv"], n_payees=2, swap=True, decoy=True)),
]


def main(out_dir: str | None = None) -> Path:
    out = Path(out_dir) if out_dir else Path(__file__).resolve().parent.parent / "tests/fixtures/synthetic/suite"
    out.mkdir(parents=True, exist_ok=True)
    for i, (name, kw) in enumerate(SUITE):
        fraud_case(name, out, 1000 + i, **kw)
    benign_case("s08", out, 2008, tricky=False)
    benign_case("s09", out, 2009, tricky=True)
    return out


if __name__ == "__main__":
    print(f"wrote {main(sys.argv[1] if len(sys.argv) > 1 else None)}")
