import hashlib
from email.message import EmailMessage
from pathlib import Path

from cybertrace.adapters import email_eml

FIXTURE = Path(__file__).parent / "fixtures/synthetic/case01/email_kyc_alert.eml"


def test_fixture_phishing_indicators():
    (e,) = email_eml.parse(FIXTURE)
    a = e.attributes
    assert e.action == "email_received" and e.actor == "alerts@sbi-kyc-verify.test"
    assert e.timestamp.isoformat() == "2026-10-29T05:32:10+00:00"
    assert a["from_display"] == "SBI Alerts"
    assert a["reply_to_differs"] is True
    assert a["authentication"] == {"spf": "fail", "dkim": "none", "dmarc": "fail"}
    assert a["links"][0]["text_shows_different_domain"] is True
    assert a["received_hops"][0]["ips"] == ["203.0.113.45"]
    assert a["received_hops"][0]["time_utc"] == "2026-10-29T05:32:12+00:00"
    assert "Subject: URGENT" in e.text and "Update now:" in e.text


def test_html_only_body_and_attachment(tmp_path):
    msg = EmailMessage()
    msg["From"] = "x@a.test"
    msg["To"] = "y@b.test"
    msg["Subject"] = "Invoice"
    msg["Date"] = "Fri, 30 Oct 2026 10:00:00 +0530"
    msg.set_content("<p>Pay at <a href='https://pay.evil.test/x'>here</a></p><script>bad()</script>",
                    subtype="html")
    msg.add_attachment(b"PK\x03\x04fake", maintype="application", subtype="zip", filename="invoice.zip")
    p = tmp_path / "m.eml"
    p.write_bytes(bytes(msg))
    (e,) = email_eml.parse(p)
    assert "Pay at here" in e.text and "bad()" not in e.text
    assert e.locator["mime_part"] == "text/html"
    assert e.attributes["links"][0]["text_shows_different_domain"] is False  # "here" shows no domain
    assert e.attributes["attachments"][0]["sha256"] == hashlib.sha256(b"PK\x03\x04fake").hexdigest()
    assert any(x["type"] == "url" and x["field"].startswith("html:") for x in e.extra_entities)


def test_missing_date_gives_no_timestamp(tmp_path):
    p = tmp_path / "n.eml"
    p.write_bytes(b"From: a@b.test\r\nTo: c@d.test\r\nSubject: hi\r\nMessage-ID: <1@b.test>\r\n\r\nbody\r\n")
    (e,) = email_eml.parse(p)
    assert e.timestamp is None and e.timestamp_original is None


def test_registrable_domain_handles_indian_suffixes():
    assert email_eml._registrable("www.onlinesbi.sbi") == "onlinesbi.sbi"
    assert email_eml._registrable("mail.cybercrime.gov.in") == "cybercrime.gov.in"
    assert email_eml._registrable("a.b.example.co.in") == "example.co.in"
