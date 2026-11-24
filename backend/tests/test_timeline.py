from cybertrace.timeline import build_timeline, parse_timestamp


def test_review_ordering_case():
    events = [
        {"event_id": "a", "timestamp_original": "30/10/2026 07:00"},       # IST assumed -> 01:30Z
        {"event_id": "b", "timestamp_original": "2026-10-30T08:00Z"},      # 08:00Z
        {"event_id": "c", "timestamp_original": "2026-10-30T09:00+05:30"}, # 03:30Z
    ]
    order = [r["event_id"] for r in build_timeline(events)["timeline"]]
    assert order == ["a", "c", "b"]


def test_iso_date_not_swapped_by_dayfirst():
    utc, _ = parse_timestamp("2026-10-05 07:00")
    assert (utc.month, utc.day) == (10, 5)


def test_naive_time_is_flagged_as_assumed_ist():
    utc, assumed = parse_timestamp("05/10/2026, 7:15 pm")
    assert assumed is True
    assert utc.isoformat() == "2026-10-05T13:45:00+00:00"


def test_explicit_zone_not_flagged():
    _, assumed = parse_timestamp("2026-10-05T07:00:00+00:00")
    assert assumed is False


def test_unparseable_is_reported_not_dropped():
    out = build_timeline([{"event_id": "x", "timestamp_original": "yesterday-ish"},
                          {"event_id": "y", "timestamp_original": None}])
    assert out["timeline"] == []
    assert {u["event_id"] for u in out["unparsed"]} == {"x", "y"}


def test_display_in_ist():
    row = build_timeline([{"event_id": "a", "timestamp_original": "2026-10-30T08:00Z"}])["timeline"][0]
    assert row["timestamp_display"].startswith("30 Oct 2026, 13:30:00")
