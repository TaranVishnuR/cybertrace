"""Assemble a case's full analysis once, for the API, the report and the extension."""
from __future__ import annotations

import hashlib
import json
import sqlite3

from . import custody, db
from .correlation import correlate_across_sources
from .graph import build_evidence_graph, find_clusters, graph_summary, to_cytoscape
from .playbooks import run_all
from .reconstruct import reconstruct_timeline
from .report import build_report_html
from .settings import Settings


class CaseNotFound(KeyError):
    pass


def analyse_case(conn: sqlite3.Connection, settings: Settings, case_id: str) -> dict:
    case = db.get_case(conn, case_id)
    if case is None:
        raise CaseNotFound(case_id)
    events = db.list_events(conn, case_id)
    for e in events:
        e["source_name"] = e["source_ref"].get("source_name")
    evidence = db.list_evidence(conn, case_id)
    complaint = json.loads(case["complaint_json"])
    ignore = [("phone", complaint["complainant_phone"])] if complaint.get("complainant_phone") else []
    received = {ev["evidence_id"]: ev["received_at"] for ev in evidence}

    g = build_evidence_graph(events, ignore=ignore)
    clusters = find_clusters(g)
    timeline = reconstruct_timeline(events, display_tz=settings.display_tz, received_at=received)
    playbooks = run_all(events, timeline=timeline["timeline"], reference_utc=case["created_at"], complaint=complaint)
    return {
        "case": case, "events": events, "evidence": evidence,
        "graph": graph_summary(g), "graph_cytoscape": to_cytoscape(g, clusters), "clusters": clusters,
        "correlation": correlate_across_sources(events, ignore=ignore),
        "timeline": timeline, "playbooks": playbooks,
    }


def public_analysis(a: dict) -> dict:
    """What /analysis returns (no full event list; use /events for that)."""
    return {"case_id": a["case"]["case_id"], "event_count": len(a["events"]), "graph": a["graph"],
            "clusters": a["clusters"], "correlation": a["correlation"], "timeline": a["timeline"],
            "playbooks": a["playbooks"]}


def run_playbooks(conn: sqlite3.Connection, settings: Settings, case_id: str, actor: str) -> list[dict]:
    """Run playbooks and tag matched events with the scenario (events.scenario_tag)."""
    a = analyse_case(conn, settings, case_id)
    tags = {}
    for pb in a["playbooks"]:
        if pb["matched"]:
            for eid in pb["event_ids"]:
                tags.setdefault(eid, pb["playbook"])
    conn.execute("UPDATE events SET scenario_tag = NULL WHERE case_id = ?", (case_id,))
    conn.executemany("UPDATE events SET scenario_tag = ? WHERE event_id = ? AND case_id = ?",
                     [(tag, eid, case_id) for eid, tag in tags.items()])
    db.log_audit(conn, actor=actor, action="PLAYBOOKS_RUN", case_id=case_id,
                 detail={pb["playbook"]: {"version": pb["version"], "matched": pb["matched"],
                                          "confidence": pb["confidence"], "events_tagged":
                                          sum(1 for t in tags.values() if t == pb["playbook"])}
                         for pb in a["playbooks"]}, commit=False)
    conn.commit()
    return a["playbooks"]


def generate_report(conn: sqlite3.Connection, settings: Settings, case_id: str, actor: str) -> str:
    """Re-check every evidence file, then build the report and log its hash."""
    if db.get_case(conn, case_id) is None:
        raise CaseNotFound(case_id)
    integrity = {ev["evidence_id"]: custody.verify_evidence(conn, settings, ev["evidence_id"], actor)
                 for ev in db.list_evidence(conn, case_id)}
    a = analyse_case(conn, settings, case_id)
    html = build_report_html(case=a["case"], evidence=a["evidence"], integrity=integrity, events=a["events"],
                             analysis=a, playbooks=a["playbooks"], audit=db.list_audit(conn, case_id),
                             generated_by=actor)
    db.log_audit(conn, actor=actor, action="REPORT_GENERATED", case_id=case_id,
                 sha256_after=hashlib.sha256(html.encode("utf-8")).hexdigest(),
                 detail={"bytes": len(html.encode("utf-8"))})
    return html
