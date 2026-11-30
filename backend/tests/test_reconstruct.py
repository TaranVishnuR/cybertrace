from decimal import Decimal

from cybertrace.reconstruct import mentions_amount, reconstruct_timeline


def ev(eid, src, ts, *, text="", action="message", precision="minute", line=None, row=None,
       entities=(), amount=None, hops=None, evidence_id=None):
    attrs = {"time_precision": precision}
    if amount:
        attrs["amount"] = amount
    if hops:
        attrs["received_hops"] = [{"time_utc": h} for h in hops]
    ref = {"excerpt": text}
    if line is not None:
        ref["line_start"] = line
    if row is not None:
        ref["row"] = row
    return {"event_id": eid, "source_name": src, "evidence_id": evidence_id or src, "timestamp_utc": ts,
            "action": action, "attributes": attrs, "source_ref": ref,
            "entities": [{"type": t, "value": v} for t, v in entities]}


DAY = "2026-10-29T18:30:00+00:00"  # 30 Oct 00:00 IST


def conflict_types(out):
    return sorted(c["type"] for c in out["conflicts"])


def test_window_from_payee_and_amount_anchors():
    events = [
        ev("c1", "chat", "2026-10-30T13:45:00+00:00", text="pay to x@ybl", entities=[("upi", "x@ybl")], line=1),
        ev("c2", "chat", "2026-10-30T13:52:00+00:00", text="Rs 49,999 got debited", line=2),
        ev("b1", "bank", DAY, precision="date", action="debit", amount="49999.00", row=5,
           entities=[("upi", "x@ybl")]),
    ]
    out = reconstruct_timeline(events)
    row = next(r for r in out["timeline"] if r["event_id"] == "b1")
    assert row["window_start_utc"] == "2026-10-30T13:45:00+00:00"
    assert row["window_end_utc"] == "2026-10-30T13:52:00+00:00"
    assert [b["bound"] for b in row["window_basis"]] == ["not_before", "not_after"]
    assert "19:15" in row["timestamp_display"] and "19:22" in row["timestamp_display"]
    assert [r["event_id"] for r in out["timeline"]] == ["c1", "b1", "c2"]


def test_window_without_anchors_is_whole_day():
    out = reconstruct_timeline([ev("b1", "bank", DAY, precision="date", action="debit", amount="500.00")])
    row = out["timeline"][0]
    assert row["window_start_utc"] == DAY and row["window_end_utc"] == "2026-10-30T18:30:00+00:00"
    assert "date only" in row["timestamp_display"]


def test_anchors_only_from_other_files_and_same_day():
    events = [
        ev("b0", "bank", "2026-10-30T13:00:00+00:00", text="x@ybl", entities=[("upi", "x@ybl")]),  # same file
        ev("c0", "chat", "2026-10-28T10:00:00+00:00", text="x@ybl", entities=[("upi", "x@ybl")]),  # other day
        ev("b1", "bank", DAY, precision="date", action="debit", amount="500.00", entities=[("upi", "x@ybl")]),
    ]
    row = next(r for r in reconstruct_timeline(events)["timeline"] if r["event_id"] == "b1")
    assert row["window_basis"] == []


def test_amount_mentioned_before_payee_is_not_an_upper_bound():
    events = [
        ev("c1", "chat", "2026-10-30T10:00:00+00:00", text="my share was 5,000"),
        ev("c2", "chat", "2026-10-30T12:00:00+00:00", text="send to x@ybl", entities=[("upi", "x@ybl")]),
        ev("b1", "bank", DAY, precision="date", action="debit", amount="5000.00", entities=[("upi", "x@ybl")]),
    ]
    out = reconstruct_timeline(events)
    row = next(r for r in out["timeline"] if r["event_id"] == "b1")
    assert [b["bound"] for b in row["window_basis"]] == ["not_before"]
    assert out["conflicts"] == []


def test_mentions_amount_forms():
    assert mentions_amount("got 1,25,000 debited", Decimal("125000.00"))
    assert mentions_amount("paid 125000.00", Decimal("125000"))
    assert not mentions_amount("paid 4999", Decimal("49999"))
    assert not mentions_amount("ref 430312345678", Decimal("4303"))
    assert not mentions_amount("call me at 50", Decimal("50"))  # too small to trust


def test_gap_flagged_against_source_rhythm():
    times = ["13:00", "13:01", "13:02", "13:04", "13:05", "13:06", "16:30", "16:31"]
    events = [ev(f"m{i}", "chat", f"2026-10-30T{t}:00+00:00", line=i) for i, t in enumerate(times)]
    gaps = reconstruct_timeline(events)["gaps"]
    assert len(gaps) == 1
    assert gaps[0]["after_event_id"] == "m5" and gaps[0]["duration_minutes"] == 204.0


def test_nights_and_weekends_are_routine_not_gaps():
    from datetime import datetime, timedelta
    events, n = [], 0
    day = datetime(2026, 3, 2)  # Monday
    for d in range(42):  # six weeks: weekends recur, so they are routine
        cur = day + timedelta(days=d)
        if cur.weekday() >= 5:
            continue
        for h in (9, 10, 11, 14, 16, 17):
            n += 1
            events.append(ev(f"e{n}", "logon.csv", (cur + timedelta(hours=h)).isoformat() + "+00:00", line=n))
    assert reconstruct_timeline(events)["gaps"] == []
    # ...but a one-off week of silence in the same log is flagged
    late = [ev(f"x{i}", "logon.csv", f"2026-05-{4 + i:02d}T10:00:00+00:00", line=n + i + 1) for i in range(3)]
    gaps = reconstruct_timeline(events + late)["gaps"]
    assert len(gaps) == 1 and gaps[0]["duration_minutes"] > 7 * 24 * 60


def test_few_events_use_absolute_threshold():
    events = [ev("a", "chat", "2026-10-30T01:00:00+00:00"), ev("b", "chat", "2026-10-30T03:00:00+00:00"),
              ev("c", "chat", "2026-10-30T12:00:00+00:00")]
    gaps = reconstruct_timeline(events)["gaps"]
    assert [g["after_event_id"] for g in gaps] == ["b"]  # 9 h > 6 h; 2 h is not


def test_out_of_order_lines_flagged():
    events = [ev("a", "chat", "2026-10-30T13:00:00+00:00", line=1),
              ev("b", "chat", "2026-10-30T12:00:00+00:00", line=2),
              ev("c", "chat", "2026-10-30T13:05:00+00:00", line=3),
              ev("d", "chat", "2026-10-30T13:06:00+00:00", line=4)]
    out = reconstruct_timeline(events)
    assert conflict_types(out) == ["out_of_order"]
    assert out["conflicts"][0]["event_ids"] == ["a", "b"]


def test_one_minute_swap_in_same_file_is_flagged():
    events = [ev("a", "chat", "2026-10-30T13:00:00+00:00", line=1),
              ev("b", "chat", "2026-10-30T13:03:00+00:00", line=2),
              ev("c", "chat", "2026-10-30T13:02:00+00:00", line=3),
              ev("d", "chat", "2026-10-30T13:04:00+00:00", line=4)]
    assert conflict_types(reconstruct_timeline(events)) == ["out_of_order"]


def test_newest_first_statement_is_not_out_of_order():
    days = ["2026-10-31", "2026-10-30", "2026-10-29", "2026-10-28"]
    events = [ev(f"r{i}", "bank", f"{d}T18:30:00+00:00", precision="date", action="debit", row=i + 2,
                 amount="100.00") for i, d in enumerate(days)]
    assert conflict_types(reconstruct_timeline(events)) == []


def test_email_date_after_received():
    e = ev("m", "mail", "2026-10-29T06:00:00+00:00", action="email_received",
           hops=["2026-10-29T05:32:12+00:00"])
    assert conflict_types(reconstruct_timeline([e])) == ["email_date_after_received"]
    ok = ev("m", "mail", "2026-10-29T05:32:10+00:00", action="email_received", hops=["2026-10-29T05:32:12+00:00"])
    assert conflict_types(reconstruct_timeline([ok])) == []


def test_same_upi_ref_different_dates():
    a = ev("a", "bank1", DAY, precision="date", action="debit", entities=[("upi_ref", "430312345678")])
    b = ev("b", "bank2", "2026-10-30T18:30:00+00:00", precision="date", action="credit",
           entities=[("upi_ref", "430312345678")])
    assert conflict_types(reconstruct_timeline([a, b])) == ["transaction_date_mismatch"]


def test_timezone_mismatch_between_exports():
    text = "Dear customer your KYC is pending, update now"
    a = ev("a", "phone1", "2026-10-30T13:35:00+00:00", text=text)
    b = ev("b", "phone2", "2026-10-30T08:06:00+00:00", text=text)  # forwarded 1 min later, phone exported in UTC
    out = reconstruct_timeline([a, b])
    assert conflict_types(out) == ["timezone_mismatch"]
    assert "5.5 h" in out["conflicts"][0]["reason"]
    assert out["conflicts"][0]["correction"] == {"source": "phone2", "minutes": 330}


def test_clock_correction_fixes_order_and_anchors():
    lure = "Dear customer your KYC is pending, update now"
    events = [
        ev("f1", "fraud", "2026-10-30T13:35:00+00:00", text=lure, line=1),
        ev("f2", "fraud", "2026-10-30T13:45:00+00:00", text="pay x@ybl", entities=[("upi", "x@ybl")], line=2),
        ev("g1", "friend", "2026-10-30T08:06:00+00:00", text=lure, line=1),             # forwarded, clock -5:30
        ev("g2", "friend", "2026-10-30T09:40:00+00:00", text="they took money to x@ybl",  # really 15:10 UTC
           entities=[("upi", "x@ybl")], line=2),
        ev("b1", "bank", DAY, precision="date", action="debit", amount="900.00", entities=[("upi", "x@ybl")]),
    ]
    out = reconstruct_timeline(events)
    rows = {r["event_id"]: r for r in out["timeline"]}
    assert rows["g2"]["timestamp_utc"] == "2026-10-30T15:10:00+00:00"
    assert "clock corrected +5:30" in rows["g2"]["timestamp_display"]
    assert rows["g2"]["timestamp_original"] is None or "08" not in str(rows["g2"]["timestamp_utc"])
    # the bank window now starts at the fraudster's message, not at the mis-zoned friend message
    assert rows["b1"]["window_start_utc"] == "2026-10-30T13:45:00+00:00"
    assert [r["event_id"] for r in out["timeline"]].index("f1") < [r["event_id"] for r in out["timeline"]].index("g1")


def test_forward_minutes_later_is_not_a_timezone_problem():
    text = "Dear customer your KYC is pending, update now"
    out = reconstruct_timeline([ev("a", "p1", "2026-10-30T13:35:00+00:00", text=text),
                                ev("b", "p2", "2026-10-30T13:47:00+00:00", text=text)])
    assert conflict_types(out) == []


def test_future_timestamp():
    e = ev("a", "chat", "2026-12-01T10:00:00+00:00", evidence_id="E1")
    out = reconstruct_timeline([e], received_at={"E1": "2026-11-24T10:00:00+00:00"})
    assert conflict_types(out) == ["future_timestamp"]
