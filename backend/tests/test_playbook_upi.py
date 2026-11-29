from pathlib import Path

import pytest

from cybertrace.evaluation import run_case_folder
from cybertrace.playbooks import upi_fraud
from cybertrace.reconstruct import reconstruct_timeline

CASE = Path(__file__).parent / "fixtures/synthetic/case01"


@pytest.fixture(scope="module")
def case01():
    r = run_case_folder(CASE)
    events = r["events"]
    pb = upi_fraud.run(events, timeline=reconstruct_timeline(events)["timeline"],
                       reference_utc="2026-10-31T10:00:00+00:00")
    return events, pb


def stage(pb, key):
    return next(s for s in pb["stages"] if s["stage"] == key)


def test_case01_full_chain(case01):
    _, pb = case01
    assert pb["matched"] and pb["confidence"] == "high"
    assert all(s["matched"] for s in pb["stages"]), [s["stage"] for s in pb["stages"] if not s["matched"]]
    assert pb["summary"]["total_loss"] == "74999.00"
    assert pb["summary"]["payees"] == ["kyc.verify@ybl", "secure.refund@okaxis"]


def test_victim_is_not_a_fraud_actor(case01):
    _, pb = case01
    assert "Ananya" not in pb["summary"]["fraud_actors"]
    assert "+91 70000 12345" in pb["summary"]["fraud_actors"]


def test_freeze_requests(case01):
    _, pb = case01
    freeze = [a for a in pb["alerts"] if a["type"] == "freeze_request"]
    assert [(a["payee"], a["total_amount"], a["upi_refs"]) for a in freeze] == [
        ("kyc.verify@ybl", "49999.00", ["430312345678"]),
        ("secure.refund@okaxis", "25000.00", ["430312349999"])]
    assert freeze[0]["payee_app_bank"] == "PhonePe (Yes Bank)"
    assert "19:15" in freeze[0]["when"][0] and "19:22" in freeze[0]["when"][0]


def test_otp_is_masked_in_notes(case01):
    _, pb = case01
    note = stage(pb, "otp_shared")["notes"][0]
    assert "482913" not in note and "48••••" in note


def test_loss_notes_cover_both_amounts(case01):
    _, pb = case01
    notes = " ".join(stage(pb, "victim_reports")["notes"])
    assert "Rs 49,999.00" in notes and "Rs 25,000.00" in notes


def test_every_stage_cites_existing_events(case01):
    events, pb = case01
    ids = {e["event_id"] for e in events}
    for s in pb["stages"]:
        assert set(s["event_ids"]) <= ids
        assert bool(s["event_ids"]) == s["matched"]


def test_lookalike_brand():
    assert upi_fraud.lookalike_brand("sbi-kyc-verify.test") == "sbi"
    assert upi_fraud.lookalike_brand("www.onlinesbi.sbi") is None
    assert upi_fraud.lookalike_brand("retail.onlinesbi.sbi") is None
    assert upi_fraud.lookalike_brand("hdfc-netbanking-login.in") == "hdfc"
    assert upi_fraud.lookalike_brand("netbanking.hdfcbank.com") is None
    assert upi_fraud.lookalike_brand("example.bank.in") is None
    assert upi_fraud.lookalike_brand("cricbuzz.com") is None


def ev(eid, actor, text, ts, action="message", src="chat", entities=()):
    return {"event_id": eid, "actor": actor, "action": action, "timestamp_utc": ts, "source_name": src,
            "attributes": {"time_precision": "minute"}, "source_ref": {"excerpt": text},
            "entities": [dict(e, field="text") for e in entities]}


def test_ordinary_chat_does_not_match():
    events = [ev("1", "A", "Please update the project report today", "2026-10-30T10:00:00+00:00"),
              ev("2", "B", "ok, will verify and send", "2026-10-30T10:05:00+00:00"),
              ev("3", "A", "pay me 500 at friend@ybl for lunch", "2026-10-30T11:00:00+00:00",
                 entities=[{"type": "upi", "value": "friend@ybl", "start": 11, "end": 21}])]
    pb = upi_fraud.run(events)
    assert not pb["matched"] and pb["confidence"] == "low"
    assert pb["alerts"] == []


def test_otp_reply_needs_different_sender_and_time_limit():
    url = "https://kyc.test/x"
    events = [
        ev("1", "F", f"Your KYC is blocked, update immediately {url}", "2026-10-30T10:00:00+00:00",
           entities=[{"type": "url", "value": url, "start": 40, "end": 40 + len(url)}]),
        ev("2", "F", "send the OTP now", "2026-10-30T10:01:00+00:00"),
        ev("3", "V", "123456", "2026-10-30T10:30:00+00:00"),  # 29 min later: too late
    ]
    pb = upi_fraud.run(events)
    assert stage(pb, "otp_request")["matched"] and not stage(pb, "otp_shared")["matched"]
    assert upi_fraud.mask_code("code 123456 ok") == "code 12•••• ok"
