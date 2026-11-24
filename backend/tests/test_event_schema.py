from app.services.analysis.event_schema import EvidenceEvent
from cybertrace.entities import extract_entities


def _event_columns(conn):
    return {r["name"] for r in conn.execute("PRAGMA table_info(events)")}


def test_model_fields_match_events_table(conn):
    assert set(EvidenceEvent(event_id="x", case_id="c", evidence_id="e").to_row()) == _event_columns(conn)


def test_scenario_tag_is_optional():
    assert EvidenceEvent(event_id="x", case_id="c", evidence_id="e").scenario_tag is None


def test_round_trip_through_events_table(conn, settings, case):
    import io
    from cybertrace import custody

    ev = custody.store_upload(conn, settings, case_id=case["case_id"], stream=io.BytesIO(b"hi\n"),
                              original_name="chat.txt", actor="officer-1")
    text = "Pay fraud@okaxis now"
    event = EvidenceEvent(
        event_id="evt-1", case_id=case["case_id"], evidence_id=ev["evidence_id"],
        timestamp_original="30/10/2026, 7:00 pm", tz_assumed=True, actor="Bank", action="message",
        entities=[e.to_dict() for e in extract_entities(text)],
        source_ref={"line": 1, "excerpt": text},
    )
    row = event.to_row()
    conn.execute(f"INSERT INTO events ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                 tuple(row.values()))
    stored = conn.execute("SELECT * FROM events WHERE event_id = 'evt-1'").fetchone()
    assert EvidenceEvent.from_row(stored) == event
