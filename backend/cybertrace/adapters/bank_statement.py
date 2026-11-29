"""Bank / UPI account statement adapter (.csv, .xlsx and text-based .pdf).

Indian bank exports put a preamble (account holder, account number, IFSC,
period) above the real header row, and every bank names its columns
differently. This adapter:
  * finds the header row by looking for a date column plus a debit, credit or
    amount column within the first 40 rows,
  * maps columns by keyword (SBI "Txn Date / Description / Debit / Credit",
    HDFC "Date / Narration / Withdrawal Amt. / Deposit Amt. / Closing Balance",
    ICICI/Axis "Transaction Remarks / Withdrawal Amount (INR)", single Amount + Dr/Cr),
  * parses UPI narrations in SBI style (UPI/DR/<ref>/<name>/<bank>/<vpa>/...)
    and HDFC style (UPI-<name>-<vpa>-<IFSC>-<ref>-...), extracting the 12-digit
    UPI reference (RRN) needed for freeze requests,
  * skips opening-balance, total and footer rows.

Most statements give only a date, not a time: such events get
time_precision="date" and must not be ordered against minute-level events
within the same day (Phase 3 handles this).

Traceability: `text` is the narration cell. For CSV, locator gives the
physical line numbers and character span of the row in the decoded file;
for XLSX, the sheet name and row number; for PDF, the page and table row.

PDF notes: tables are read with pdfplumber. Text wrapped inside a cell is
joined WITHOUT a space, because banks wrap long narrations mid-token and
identifiers (UPI IDs, references) must stay intact; a counterparty name may
lose a space as a result. Scanned (image-only) PDFs have no text layer and
are reported as unsupported.
"""
from __future__ import annotations

import csv
import io
import re
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path

from .common import DraftEvent, line_spans, read_text

NAME = "bank_statement"
VERSION = "1.0"

UPI_SBI_RE = re.compile(
    r"UPI/(?P<dir>DR|CR)/(?P<ref>\d{12})/(?P<name>[^/]*)/(?P<bank>[^/]*)/(?P<vpa>[\w.\-]+@[A-Za-z0-9]+)",
    re.IGNORECASE)
UPI_HDFC_RE = re.compile(
    r"UPI-(?P<name>[^-]*)-(?P<vpa>[\w.]+@[A-Za-z0-9]+)-(?P<ifsc>[A-Z]{4}0[A-Z0-9]{6})-(?P<ref>\d{12})",
    re.IGNORECASE)
CHANNELS = ("UPI", "NEFT", "IMPS", "RTGS", "ATM", "POS", "NACH", "ECS", "CHQ", "BY TRANSFER", "TO TRANSFER")
SKIP_ROW_RE = re.compile(r"^\W*(opening balance|closing balance|total\b|grand total|statement summary|this is a computer generated)", re.IGNORECASE)


def _norm_header(h: object) -> str:
    s = re.sub(r"[^a-z0-9/ ]", " ", str(h or "").lower())
    return re.sub(r"\s+", " ", s).strip()


def _classify_header(h: str) -> str | None:
    if not h:
        return None
    if "balance" in h:
        return "balance"
    if "value" in h and "dat" in h:
        return "value_date"
    if "date" in h or h in ("dt", "txn dt", "tran dt"):
        return "date"
    if h in ("dr/cr", "cr/dr", "type", "txn type", "transaction type", "d/c"):
        return "drcr"
    if "withdrawal" in h or "debit" in h or h == "dr":
        return "debit"
    if "deposit" in h or "credit" in h or h == "cr":
        return "credit"
    if "amount" in h:
        return "amount"
    if any(k in h for k in ("narration", "description", "particulars", "remarks", "details")):
        return "description"
    if any(k in h for k in ("ref", "chq", "cheque", "utr")):
        return "reference"
    return None


def _map_columns(row: list) -> dict[str, int] | None:
    cols: dict[str, int] = {}
    for idx, cell in enumerate(row):
        kind = _classify_header(_norm_header(cell))
        if kind and kind not in cols:
            cols[kind] = idx
    if "date" not in cols and "value_date" in cols:
        cols["date"] = cols["value_date"]
    if "date" in cols and ({"debit", "credit"} & cols.keys() or "amount" in cols):
        return cols
    return None


def parse_amount(value: object) -> Decimal | None:
    if value is None:
        return None
    if isinstance(value, (int, float, Decimal)):
        return Decimal(str(value)).quantize(Decimal("0.01"))
    s = str(value).strip()
    s = re.sub(r"(?i)(inr|rs\.?|₹|cr|dr)", "", s).replace(",", "").strip()
    if s in ("", "-", "--"):
        return None
    try:
        d = Decimal(s)
    except InvalidOperation:
        return None
    return d.quantize(Decimal("0.01"))


def _parse_date(value: object) -> tuple[datetime | None, str]:
    if isinstance(value, datetime):
        precision = "date" if (value.hour, value.minute, value.second) == (0, 0, 0) else "second"
        return value.replace(tzinfo=None) if value.tzinfo is None else value, precision
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day), "date"
    s = str(value or "").strip()
    if not s or not re.search(r"\d", s):
        return None, "date"
    has_time = bool(re.search(r"\d{1,2}:\d{2}", s))
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        from dateutil import parser as dateparser
        try:
            dt = dateparser.parse(s, dayfirst=True)
        except (ValueError, OverflowError):
            return None, "date"
    return dt, ("minute" if has_time else "date")


def _parse_narration(text: str) -> tuple[dict, list[dict]]:
    attrs: dict = {}
    extra: list[dict] = []
    upper = text.upper().strip()
    for ch in CHANNELS:
        if upper.startswith(ch) or f"/{ch}/" in upper or f"-{ch}-" in upper:
            attrs["channel"] = ch
            break
    m = UPI_SBI_RE.search(text) or UPI_HDFC_RE.search(text)
    if m:
        attrs["channel"] = "UPI"
        attrs["counterparty_name"] = m.group("name").strip() or None
        attrs["counterparty_vpa"] = m.group("vpa").lower()
        attrs["upi_ref"] = m.group("ref")
        extra.append({"type": "upi_ref", "value": m.group("ref"), "raw": m.group("ref"),
                      "start": m.start("ref"), "end": m.end("ref"), "field": "text"})
        # The narration layout tells us exactly where the VPA is, even when it is
        # hyphen-delimited (HDFC), which the general extractor deliberately skips.
        extra.append({"type": "upi", "value": m.group("vpa").lower(), "raw": m.group("vpa"),
                      "start": m.start("vpa"), "end": m.end("vpa"), "field": "text"})
    return attrs, extra


# ------------------------------------------------------------------ readers
def _csv_rows(path: Path) -> tuple[list[tuple[list, dict]], str]:
    text, encoding = read_text(path)
    spans = line_spans(text)
    reader = csv.reader(io.StringIO(text, newline=""))
    rows, prev_line = [], 0
    for row in reader:
        first, last = prev_line + 1, reader.line_num
        prev_line = last
        if first - 1 >= len(spans):
            break
        loc = {"line_start": first, "line_end": last,
               "char_start": spans[first - 1][0], "char_end": spans[min(last, len(spans)) - 1][1]}
        rows.append((row, loc))
    return rows, encoding


def _xlsx_rows(path: Path) -> tuple[list[tuple[list, dict]], str]:
    from openpyxl import load_workbook

    wb = load_workbook(path, read_only=True, data_only=True)
    try:
        for ws in wb.worksheets:
            rows = [(list(r), {"sheet": ws.title, "row": i})
                    for i, r in enumerate(ws.iter_rows(values_only=True), start=1)]
            if any(_map_columns(r) for r, _ in rows[:40]):
                return rows, "xlsx"
        return [], "xlsx"
    finally:
        wb.close()


def _pdf_rows(path: Path) -> tuple[list[tuple[list, dict]], str]:
    try:
        import pdfplumber
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("pdfplumber is not installed (pip install pdfplumber)") from exc
    rows: list[tuple[list, dict]] = []
    with pdfplumber.open(path) as pdf:
        for pno, page in enumerate(pdf.pages, start=1):
            tables = page.find_tables()
            if pno == 1:
                top = tables[0].bbox[1] if tables else page.height
                above = page.crop((0, 0, page.width, top)).extract_text() or ""
                for i, line in enumerate(above.splitlines(), start=1):
                    key, sep, value = line.partition(":")
                    rows.append(([key.strip(), value.strip()] if sep else [line.strip()],
                                 {"page": pno, "preamble_line": i}))
            for t in tables:
                for rno, row in enumerate(t.extract(), start=1):
                    rows.append(([(c or "").replace("\n", "") for c in row], {"page": pno, "row": rno}))
    return rows, "pdf"


def _rows(path: Path):
    suffix = path.suffix.lower()
    if suffix == ".xlsx":
        return _xlsx_rows(path)
    if suffix == ".pdf":
        return _pdf_rows(path)
    return _csv_rows(path)


def sniff(path: Path) -> bool:
    try:
        rows, _ = _rows(path)
    except Exception:
        return False
    return any(_map_columns(r) for r, _ in rows[:40])


def _cell(row: list, idx: int | None) -> object:
    return row[idx] if idx is not None and idx < len(row) else None


def parse(path: Path, source_name: str = "") -> list[DraftEvent]:
    path = Path(path)
    rows, encoding = _rows(path)

    header_at, cols = None, None
    for k, (row, _) in enumerate(rows[:40]):
        cols = _map_columns(row)
        if cols:
            header_at = k
            break
    if cols is None:
        return []

    statement: dict = {}
    for row, _ in rows[:header_at]:
        cells = [str(c).strip() for c in row if c not in (None, "")]
        if len(cells) >= 2:
            key = _norm_header(cells[0])
            if "account" in key and ("no" in key or "number" in key):
                statement["account_number"] = cells[1]
            elif "name" in key:
                statement["account_holder"] = cells[1]
            elif "ifs" in key:
                statement["ifsc"] = cells[1]
    holder = statement.get("account_holder")
    header_row, header_loc = rows[header_at]

    events: list[DraftEvent] = []
    for row, loc in rows[header_at + 1:]:
        if not any(c not in (None, "") for c in row):
            continue
        first_text = next((str(c).strip().lower() for c in row
                           if c not in (None, "") and not re.fullmatch(r"[\d/.\-: ]+", str(c).strip())), "")
        if SKIP_ROW_RE.match(first_text):
            continue
        raw_date = _cell(row, cols["date"])
        ts, precision = _parse_date(raw_date)
        if ts is None:
            continue

        debit = parse_amount(_cell(row, cols.get("debit")))
        credit = parse_amount(_cell(row, cols.get("credit")))
        if debit is None and credit is None and "amount" in cols:
            amt = parse_amount(_cell(row, cols["amount"]))
            flag = str(_cell(row, cols.get("drcr")) or _cell(row, cols["amount"]) or "").upper()
            if amt is not None:
                if "CR" in flag or flag.startswith("C"):
                    credit = amt
                else:
                    debit = amt
        if not debit and not credit:
            continue
        direction = "debit" if debit else "credit"
        amount = debit if debit else credit

        narration = str(_cell(row, cols.get("description")) or "").strip()
        attrs, extra = _parse_narration(narration)
        reference = _cell(row, cols.get("reference"))
        balance = parse_amount(_cell(row, cols.get("balance")))
        attrs.update({
            "direction": direction, "amount": str(amount), "currency": "INR",
            "balance": str(balance) if balance is not None else None,
            "reference": str(reference).strip() if reference not in (None, "") else None,
            "statement": statement, "encoding": encoding,
            "columns": {k: str(header_row[v]) for k, v in cols.items()},
        })
        raw_date_s = raw_date.isoformat() if isinstance(raw_date, (date, datetime)) else str(raw_date).strip()
        events.append(DraftEvent(
            timestamp=ts,
            timestamp_original=raw_date_s,
            actor=holder,
            action=direction,
            text=narration,
            locator={**loc, "header": {**header_loc}},
            time_precision=precision,
            attributes=attrs,
            extra_entities=extra,
        ))
    return events
