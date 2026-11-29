import json
from pathlib import Path

from cybertrace.adapters import bank_statement, select_adapter

SUITE = Path(__file__).parent / "fixtures/synthetic/suite"


def test_pdf_statement_rows_and_locators():
    path = SUITE / "s04/sbi_statement.pdf"
    assert select_adapter(path, path.name) is bank_statement
    evs = bank_statement.parse(path)
    truth = json.loads((SUITE / "s04/ground_truth.json").read_text(encoding="utf-8"))
    debit_step = next(s for s in truth["story_steps"] if s["action"] == "debit")
    match = [e for e in evs if e.locator.get("page") == debit_step["locator"]["page"]
             and e.locator.get("row") == debit_step["locator"]["row"]]
    assert len(match) == 1
    e = match[0]
    assert e.action == "debit" and e.attributes["amount"] == debit_step["amount"]
    assert e.attributes["upi_ref"] == debit_step["upi_ref"]
    assert e.attributes["statement"]["account_number"] == "XXXXXXXX7788"
    assert e.time_precision == "date"


def test_scanned_or_tableless_pdf_is_unsupported(tmp_path):
    from reportlab.pdfgen import canvas
    p = tmp_path / "letter.pdf"
    c = canvas.Canvas(str(p))
    c.drawString(72, 720, "Just a letter, no statement table.")
    c.save()
    import pytest
    from cybertrace.adapters import UnsupportedEvidence
    with pytest.raises(UnsupportedEvidence, match="no statement table"):
        select_adapter(p, p.name)
