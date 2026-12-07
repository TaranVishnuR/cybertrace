"""Run the whole synthetic case through ingestion and compare with its answer key."""
import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

from cybertrace import custody, db, ingest
from cybertrace.adapters import UnsupportedEvidence
from cybertrace.adapters.common import read_text
from cybertrace.correlation import correlate_across_sources
from cybertrace.timeline import build_timeline

CASE = Path(__file__).parent / "fixtures/synthetic/case01"
TRUTH = json.loads((CASE / "ground_truth.json").read_text(encoding="utf-8"))


@pytest.fixture
def loaded(conn, settings, case):
    by_name = {}
    for name in TRUTH["files"].values():
        with open(CASE / name, "rb") as f:
            ev = custody.store_upload(conn, settings, case_id=case["case_id"], stream=f,
                                      original_name=name, actor="officer-1")
        ingest.ingest_evidence(conn, settings, ev["evidence_id"], "officer-1")
        by_name[name] = ev
    events = db.list_events(conn, case["case_id"])
    for e in events:
        e["source_name"] = e["source_ref"]["source_name"]
    return by_name, events


def test_every_expected_cross_source_link_is_found(loaded):
    _, events = loaded
    found = {(l["entity_type"], l["entity_value"], l["source_a"], l["source_b"])
             for l in correlate_across_sources(events)["links"]}
    expected = {(l["entity_type"], l["entity_value"], l["source_a"], l["source_b"])
                for l in TRUTH["expected_cross_source_links"]}
    assert expected - found == set(), "missed links"
    assert found - expected == set(), "unexpected links"


def test_key_entities_found_in_each_file(loaded):
    _, events = loaded
    for ent in TRUTH["key_entities"]:
        for name in ent["appears_in"]:
            assert any(x["type"] == ent["type"] and x["value"] == ent["value"]
                       for e in events if e["source_name"] == name for x in e["entities"]), (ent, name)


def test_story_steps_have_right_time_action_and_location(loaded):
    _, events = loaded
    for step in TRUTH["story_steps"]:
        candidates = [e for e in events if e["source_name"] == step["file"]]
        loc = step["locator"]
        if "line_start" in loc:
            candidates = [e for e in candidates if e["source_ref"]["line_start"] == loc["line_start"]]
        if "row" in loc:
            candidates = [e for e in candidates if e["source_ref"].get("row") == loc["row"]]
        assert len(candidates) == 1, step
        e = candidates[0]
        assert e["action"] == step["action"], step
        assert e["timestamp_utc"] == step["timestamp_utc"], step
        assert e["attributes"]["time_precision"] == step["time_precision"], step
        if "amount" in step:
            assert e["attributes"]["amount"] == step["amount"]
            assert e["attributes"]["upi_ref"] == step["upi_ref"]


def test_timeline_orders_timed_story_steps(loaded):
    _, events = loaded
    timeline = build_timeline(events)
    assert timeline["unparsed"] == []
    pos = {r["event_id"]: i for i, r in enumerate(timeline["timeline"])}
    timed = [s for s in TRUTH["story_steps"] if s["time_precision"] != "date"]
    ids = []
    for s in timed:
        e = next(e for e in events if e["source_name"] == s["file"] and e["timestamp_utc"] == s["timestamp_utc"]
                 and e["action"] == s["action"])
        ids.append(e["event_id"])
    assert [pos[i] for i in ids] == sorted(pos[i] for i in ids)


def test_traceability_every_text_entity_reopens_exactly(loaded, settings):
    by_name, events = loaded
    checked = 0
    for e in events:
        ref = e["source_ref"]
        if ref["adapter"] == "email_eml":
            continue  # text is rebuilt from decoded MIME parts, not a byte slice
        path = custody.original_file(settings, by_name[ref["source_name"]])
        assert hashlib.sha256(path.read_bytes()).hexdigest() == ref["sha256"]
        for x in e["entities"]:
            if x["field"] != "text":
                continue
            assert ref["excerpt"][x["start"]:x["end"]] == x["raw"], (e["event_id"], x)
            if ref["adapter"] == "whatsapp_txt":
                file_text, _ = read_text(path)
                s = ref["text_start"]
                assert file_text[s + x["start"]:s + x["end"]] == x["raw"]
            checked += 1
    assert checked >= 15


def test_reingest_replaces_and_is_audited(conn, settings, case, loaded):
    by_name, events = loaded
    ev = by_name[TRUTH["files"]["chat_fraud"]]
    before = [e["event_id"] for e in events if e["evidence_id"] == ev["evidence_id"]]
    out = ingest.ingest_evidence(conn, settings, ev["evidence_id"], "officer-2")
    after = [e["event_id"] for e in db.list_events(conn, case["case_id"], ev["evidence_id"])]
    assert out["replaced_previous"] == len(before) and sorted(after) == sorted(before)  # stable IDs
    last = db.list_audit(conn, case["case_id"])[-1]
    assert last["action"] == "EVENTS_EXTRACTED" and last["actor"] == "officer-2"


def test_tampered_working_copy_is_not_parsed(conn, settings, case, loaded):
    by_name, _ = loaded
    ev = by_name[TRUTH["files"]["sbi"]]
    custody.working_file(settings, ev).write_bytes(b"Date,Narration,Debit\n01/01/2026,FAKE,1\n")
    with pytest.raises(ingest.IntegrityError):
        ingest.ingest_evidence(conn, settings, ev["evidence_id"], "officer-1")
    assert len(db.list_events(conn, case["case_id"], ev["evidence_id"])) == 5  # old events kept


def test_unsupported_file_is_audited(conn, settings, case):
    import io
    ev = custody.store_upload(conn, settings, case_id=case["case_id"],
                              stream=io.BytesIO(b"just notes, no chat\n"), original_name="notes.txt",
                              actor="officer-1")
    with pytest.raises(UnsupportedEvidence):
        ingest.ingest_evidence(conn, settings, ev["evidence_id"], "officer-1")
    assert db.list_audit(conn, case["case_id"])[-1]["action"] == "INGEST_SKIPPED"


def test_old_database_gets_attributes_column(settings):
    c = sqlite3.connect(settings.db_path)
    c.execute("CREATE TABLE events (event_id TEXT PRIMARY KEY, case_id TEXT, evidence_id TEXT,"
              " timestamp_utc TEXT, timestamp_original TEXT, tz_assumed INTEGER NOT NULL DEFAULT 0,"
              " actor TEXT, action TEXT, entities_json TEXT NOT NULL DEFAULT '[]',"
              " source_ref_json TEXT NOT NULL DEFAULT '{}', scenario_tag TEXT)")
    c.commit()
    c.close()
    conn = db.connect(settings)
    db.init_db(conn)
    assert "attributes_json" in {r["name"] for r in conn.execute("PRAGMA table_info(events)")}
    conn.close()
