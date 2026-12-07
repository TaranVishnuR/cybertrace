"""Score the pipeline against a synthetic case's answer key (ground_truth.json).

Metrics:
  links       precision / recall / F1 of cross-file links (entity, file pair)
  entities    recall of key entities in each file they should be found in
  timeline    Kendall tau between the true story order and the reconstructed
              order, compared with a naive baseline that puts date-only rows
              at 00:00 (what Phases 1-2 did)
  windows     for date-only rows: does the inferred window contain the true
              time, and how wide is it
  traceability share of text entities whose recorded offsets re-open to the
              exact same characters in the stored evidence
  conflicts / gaps   counted against the answer key's expected lists
                     (missing lists mean "none expected")
"""
from __future__ import annotations

import json
import tempfile
from datetime import datetime
from itertools import combinations
from pathlib import Path
from typing import Any

from . import custody, db, ingest
from .adapters import UnsupportedEvidence
from .adapters.common import read_text
from .correlation import correlate_across_sources
from .graph import build_evidence_graph, find_clusters
from .reconstruct import reconstruct_timeline
from .settings import Settings, ensure_dirs
from .timeline import build_timeline


# ------------------------------------------------------------------ running
def run_case_folder(folder: Path, data_dir: Path | None = None) -> dict:
    """Ingest every file listed in the folder's ground_truth.json into a fresh database."""
    folder = Path(folder)
    truth = json.loads((folder / "ground_truth.json").read_text(encoding="utf-8"))
    settings = Settings(data_dir=Path(data_dir or tempfile.mkdtemp(prefix="cybertrace-eval-")))
    ensure_dirs(settings)
    conn = db.connect(settings)
    db.init_db(conn)
    case = db.create_case(conn, {"complaint_no": f"EVAL-{truth['case']}", "category": "evaluation"}, "evaluator")
    evidence, skipped = {}, {}
    for name in truth["files"].values():
        with open(folder / name, "rb") as f:
            ev = custody.store_upload(conn, settings, case_id=case["case_id"], stream=f,
                                      original_name=name, actor="evaluator")
        try:
            ingest.ingest_evidence(conn, settings, ev["evidence_id"], "evaluator")
        except UnsupportedEvidence as exc:  # e.g. no Tesseract on this machine
            skipped[name] = str(exc)
        evidence[name] = ev
    events = db.list_events(conn, case["case_id"])
    conn.close()
    for e in events:
        e["source_name"] = e["source_ref"]["source_name"]
    return {"truth": truth, "events": events, "evidence": evidence, "settings": settings, "skipped": skipped}


# ------------------------------------------------------------------ metrics
def prf(found: set, expected: set) -> dict:
    tp = len(found & expected)
    p = tp / len(found) if found else (1.0 if not expected else 0.0)
    r = tp / len(expected) if expected else 1.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return {"precision": round(p, 3), "recall": round(r, 3), "f1": round(f1, 3), "true_positives": tp,
            "found": len(found), "expected": len(expected),
            "missed": sorted(_as_list(x) for x in expected - found),
            "unexpected": sorted(_as_list(x) for x in found - expected)}


def _as_list(x):
    return list(x) if isinstance(x, tuple) else [x]


def kendall_tau(true_order: list, predicted_rank: dict) -> float:
    """Tau-a between the true order and predicted ranks (1.0 = identical order)."""
    items = [x for x in true_order if x in predicted_rank]
    if len(items) < 2:
        return 1.0
    conc = disc = 0
    for a, b in combinations(items, 2):  # a precedes b in the truth
        if predicted_rank[a] < predicted_rank[b]:
            conc += 1
        elif predicted_rank[a] > predicted_rank[b]:
            disc += 1
    n = len(items) * (len(items) - 1) / 2
    return round((conc - disc) / n, 3)


def match_steps(events: list[dict], truth: dict) -> dict[int, str]:
    """Map each story step to the event at its file + location."""
    out = {}
    for step in truth["story_steps"]:
        cands = [e for e in events if e["source_name"] == step["file"] and e["action"] == step["action"]]
        loc = step["locator"]
        if "line_start" in loc:
            cands = [e for e in cands if e["source_ref"].get("line_start") == loc["line_start"]]
        elif "bubble" in loc:
            cands = [e for e in cands if e["source_ref"].get("bubble") == loc["bubble"]]
        elif "row" in loc:
            cands = [e for e in cands if e["source_ref"].get("row") == loc["row"]
                     and e["source_ref"].get("page") == loc.get("page")]
        if len(cands) == 1:
            out[step["step"]] = cands[0]["event_id"]
    return out


def traceability(events: list[dict], evidence: dict, settings: Settings) -> dict:
    checked = ok = 0
    failures = []
    texts = {}
    for e in events:
        ref = e["source_ref"]
        for x in e["entities"]:
            if x.get("field") != "text" or x.get("start") is None:
                continue
            checked += 1
            good = ref["excerpt"][x["start"]:x["end"]] == x["raw"]
            if good and ref["adapter"] == "whatsapp_txt":
                path = custody.original_file(settings, evidence[ref["source_name"]])
                if path not in texts:
                    texts[path] = read_text(path)[0]
                s = ref["text_start"]
                good = texts[path][s + x["start"]:s + x["end"]] == x["raw"]
            ok += good
            if not good:
                failures.append({"event_id": e["event_id"], "entity": x["raw"]})
    return {"checked": checked, "exact": ok, "rate": round(ok / checked, 3) if checked else 1.0,
            "failures": failures[:20]}


def evaluate(run: dict) -> dict:
    truth, events, evidence = run["truth"], run["events"], run["evidence"]

    found_links = {(l["entity_type"], l["entity_value"], l["source_a"], l["source_b"])
                   for l in correlate_across_sources(events)["links"]}
    expected_links = {(l["entity_type"], l["entity_value"], l["source_a"], l["source_b"])
                      for l in truth["expected_cross_source_links"]}

    exp_ents, got_ents = set(), set()
    for ent in truth["key_entities"]:
        for name in ent["appears_in"]:
            exp_ents.add((ent["type"], ent["value"], name))
    for e in events:
        for x in e["entities"]:
            got_ents.add((x["type"], x["value"], e["source_name"]))
    entity_recall = len(exp_ents & got_ents) / len(exp_ents) if exp_ents else 1.0

    received = {ev["evidence_id"]: ev["received_at"] for ev in evidence.values()}
    rec = reconstruct_timeline(events, received_at=received)
    naive = build_timeline(events)
    step_to_event = match_steps(events, truth)
    true_order = [s["step"] for s in truth["story_steps"]]  # already in story order
    rank_new = {e: i for i, e in enumerate(r["event_id"] for r in rec["timeline"])}
    rank_naive = {e: i for i, e in enumerate(r["event_id"] for r in naive["timeline"])}
    steps_rank_new = {s: rank_new[eid] for s, eid in step_to_event.items() if eid in rank_new}
    steps_rank_naive = {s: rank_naive[eid] for s, eid in step_to_event.items() if eid in rank_naive}

    rows = {r["event_id"]: r for r in rec["timeline"]}
    windows = []
    for s in truth["story_steps"]:
        if "true_timestamp_utc" not in s or s["step"] not in step_to_event:
            continue
        r = rows[step_to_event[s["step"]]]
        start, end = (datetime.fromisoformat(r["window_start_utc"]), datetime.fromisoformat(r["window_end_utc"]))
        true_t = datetime.fromisoformat(s["true_timestamp_utc"])
        windows.append({"step": s["step"], "description": s["description"],
                        "contains_true_time": start <= true_t <= end,
                        "width_minutes": round((end - start).total_seconds() / 60, 1),
                        "window": r["timestamp_display"]})

    exp_conf = {(c["type"], tuple(sorted(c.get("files", [])))) for c in truth.get("expected_conflicts", [])}
    got_conf = set()
    by_id = {e["event_id"]: e for e in events}
    for c in rec["conflicts"]:
        got_conf.add((c["type"], tuple(sorted({by_id[i]["source_name"] for i in c["event_ids"] if i in by_id}))))
    exp_gaps = {g["file"] for g in truth.get("expected_gaps", [])}
    got_gaps = {g["source"] for g in rec["gaps"]}

    clusters = find_clusters(build_evidence_graph(events))

    # links without normalisation: identifiers must be written identically (Phase 1 behaviour)
    raw_in_file = {}
    for e in events:
        for x in e["entities"]:
            raw = str(x.get("raw") or x["value"]).casefold().strip()
            raw_in_file.setdefault((x["type"], x["value"]), {}).setdefault(raw, set()).add(e["source_name"])
    ablation_links = set()
    for (etype, value), by_raw in raw_in_file.items():
        for files in by_raw.values():
            for a, b in combinations(sorted(files), 2):
                ablation_links.add((etype, value, a, b))

    ocr_files = set(truth.get("ocr_files", []))
    exp_ocr = {x for x in exp_ents if x[2] in ocr_files}
    exp_txt = exp_ents - exp_ocr

    pb_truth = truth.get("playbook", {}).get("upi_fraud")
    playbook = None
    if pb_truth is not None:
        from .playbooks import upi_fraud
        pb = upi_fraud.run(events, timeline=rec["timeline"])
        playbook = {
            "expected_match": pb_truth["matched"], "matched": pb["matched"], "confidence": pb["confidence"],
            "correct": pb["matched"] == pb_truth["matched"],
            "payees": prf(set(pb["summary"]["payees"]), set(pb_truth["payees"])),
            "total_loss": pb["summary"]["total_loss"], "expected_total_loss": pb_truth["total_loss"],
            "loss_correct": pb["summary"]["total_loss"] == pb_truth["total_loss"] if pb_truth["matched"] else None,
            "stages_matched": pb["summary"]["stages_matched"],
        }

    return {
        "case": truth["case"],
        "skipped_files": run.get("skipped", {}),
        "events": len(events),
        "files": len(evidence),
        "links": prf(found_links, expected_links),
        "entity_recall": round(entity_recall, 3),
        "entity_recall_text": round(len(exp_txt & got_ents) / len(exp_txt), 3) if exp_txt else None,
        "entity_recall_ocr": round(len(exp_ocr & got_ents) / len(exp_ocr), 3) if exp_ocr else None,
        "links_without_normalisation": prf(ablation_links & found_links | ablation_links, expected_links),
        "playbook": playbook,
        "steps_matched": f"{len(step_to_event)}/{len(truth['story_steps'])}",
        "timeline_kendall_tau": kendall_tau(true_order, steps_rank_new),
        "timeline_kendall_tau_naive_baseline": kendall_tau(true_order, steps_rank_naive),
        "date_only_windows": windows,
        "conflicts": prf(got_conf, exp_conf),
        "gaps": prf(got_gaps, exp_gaps),
        "traceability": traceability(events, evidence, run["settings"]),
        "largest_cluster": {"events": clusters[0]["event_count"], "files": len(clusters[0]["sources"])}
        if clusters else None,
    }


def _pr(m: dict) -> str:
    """Don't report a score when the case has nothing to find."""
    if m["expected"] == 0:
        return "n/a: none planted in this case" + (f", {m['found']} false alarm(s)" if m["found"] else ", none raised")
    return f"{m['precision']} / {m['recall']}"


def to_markdown(r: dict) -> str:
    w = r["date_only_windows"]
    lines = [
        f"## Evaluation: {r['case']}",
        "",
        "| Metric | Result |",
        "|---|---|",
        f"| Files / events | {r['files']} / {r['events']} |",
        f"| Cross-file links: precision / recall / F1 | {r['links']['precision']} / {r['links']['recall']} / {r['links']['f1']} "
        f"({r['links']['true_positives']} of {r['links']['expected']} expected, {len(r['links']['unexpected'])} unexpected) |",
        f"| Key entity recall | {r['entity_recall']} |",
        f"| Story steps located | {r['steps_matched']} |",
        f"| Timeline order, Kendall tau (Phase 3) | {r['timeline_kendall_tau']} |",
        f"| Timeline order, Kendall tau (naive baseline) | {r['timeline_kendall_tau_naive_baseline']} |",
        f"| Date-only windows containing the true time | {sum(x['contains_true_time'] for x in w)}/{len(w)} |",
        f"| Conflicts: precision / recall | {_pr(r['conflicts'])} |",
        f"| Gaps: precision / recall | {_pr(r['gaps'])} |",
        f"| Traceability (exact re-open) | {r['traceability']['exact']}/{r['traceability']['checked']} |",
    ]
    if w:
        lines += ["", "Date-only windows:", ""]
        lines += [f"- Step {x['step']} ({x['description']}): {x['window']}, {x['width_minutes']:.0f} min wide, "
                  f"{'contains' if x['contains_true_time'] else 'MISSES'} the true time" for x in w]
    return "\n".join(lines)


def run_and_evaluate(folder: Path) -> dict:
    return evaluate(run_case_folder(folder))


__all__: list[Any] = ["run_case_folder", "evaluate", "run_and_evaluate", "to_markdown", "kendall_tau", "prf"]
