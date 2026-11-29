from datetime import datetime
from decimal import Decimal

from openpyxl import Workbook

from cybertrace.adapters import bank_statement as bank
from cybertrace.adapters.common import read_text


def write(tmp_path, content, name="stmt.csv"):
    p = tmp_path / name
    p.write_text(content, encoding="utf-8", newline="")
    return p


def test_sbi_style_with_preamble_and_footer(tmp_path):
    p = write(tmp_path,
              "Account Name :,TEST USER\nAccount Number :,XX1234\n\n"
              "Txn Date,Value Date,Description,Ref No./Cheque No.,Debit,Credit,Balance\n"
              "30 Oct 2026,30 Oct 2026,UPI/DR/430312345678/KYC VERIFY/YESB/kyc.verify@ybl/Payment,REF1,\"49,999.00\",,\"2,311.50\"\n"
              "\n**This is a computer generated statement\n")
    (e,) = bank.parse(p)
    assert e.action == "debit" and e.attributes["amount"] == "49999.00"
    assert e.attributes["upi_ref"] == "430312345678"
    assert e.attributes["counterparty_vpa"] == "kyc.verify@ybl"
    assert e.attributes["statement"]["account_number"] == "XX1234"
    assert e.actor == "TEST USER"
    assert e.time_precision == "date"
    assert e.timestamp == datetime(2026, 10, 30)


def test_hdfc_hyphen_narration_gives_vpa_entity(tmp_path):
    p = write(tmp_path, "Date,Narration,Chq./Ref.No.,Value Dt,Withdrawal Amt.,Deposit Amt.,Closing Balance\n"
                        "30/10/26,UPI-SECURE REFUND-secure.refund@okaxis-UTIB0000123-430312349999-PAYMENT,"
                        "0000430312349999,30/10/26,25000.00,,6000.00\n")
    (e,) = bank.parse(p)
    types = {(x["type"], x["value"]) for x in e.extra_entities}
    assert ("upi", "secure.refund@okaxis") in types and ("upi_ref", "430312349999") in types
    for x in e.extra_entities:
        assert e.text[x["start"]:x["end"]] == x["raw"]


def test_single_amount_with_drcr_column(tmp_path):
    p = write(tmp_path, "Transaction Date,Transaction Remarks,Amount (INR),Dr/Cr,Balance\n"
                        "30/10/2026 19:16,UPI/DR/430312345678/X/YESB/x@ybl/p,\"1,000.00\",DR,500\n"
                        "31/10/2026,Salary,₹ 2000,CR,2500\n")
    evs = bank.parse(p)
    assert [(e.action, e.attributes["amount"]) for e in evs] == [("debit", "1000.00"), ("credit", "2000.00")]
    assert evs[0].time_precision == "minute"
    assert evs[0].timestamp == datetime(2026, 10, 30, 19, 16)


def test_opening_balance_and_blank_amount_rows_skipped(tmp_path):
    p = write(tmp_path, "Date,Particulars,Withdrawals,Deposits,Balance\n"
                        "01/10/2026,Opening Balance,,,100.00\n"
                        "02/10/2026,TOTALENERGIES FUEL,50.00,,50.00\n"
                        "03/10/2026,nothing moved,,,50.00\n")
    evs = bank.parse(p)
    assert [e.text for e in evs] == ["TOTALENERGIES FUEL"]  # "TOTAL..." merchant is not a total row


def test_csv_locator_points_at_row(tmp_path):
    p = write(tmp_path, "Date,Narration,Debit,Credit\r\n02/10/2026,TEA STALL,20.00,\r\n")
    (e,) = bank.parse(p)
    text, _ = read_text(p)
    row = text[e.locator["char_start"]:e.locator["char_end"]]
    assert row == "02/10/2026,TEA STALL,20.00," and e.locator["line_start"] == 2


def test_xlsx_with_real_datetime_cells(tmp_path):
    wb = Workbook()
    ws = wb.active
    ws.append(["Account No", "XX9"])
    ws.append(["Value Date", "Description", "Debit", "Credit"])
    ws.append([datetime(2026, 10, 30, 19, 16, 5), "UPI/DR/430312345678/X/YESB/x@ybl/p", 10, None])
    ws.append([datetime(2026, 10, 31), "Refund", None, 10])
    p = tmp_path / "s.xlsx"
    wb.save(p)
    evs = bank.parse(p)
    assert [e.time_precision for e in evs] == ["second", "date"]
    assert evs[0].locator == {"sheet": "Sheet", "row": 3, "header": {"sheet": "Sheet", "row": 2}}


def test_parse_amount_variants():
    assert bank.parse_amount("₹ 1,23,456.5") == Decimal("123456.50")
    assert bank.parse_amount("500.00 Cr") == Decimal("500.00")
    assert bank.parse_amount("-") is None and bank.parse_amount("") is None


def test_sniff_rejects_non_statement_csv(tmp_path):
    assert not bank.sniff(write(tmp_path, "name,age\nA,3\n"))
