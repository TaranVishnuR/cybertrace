"""Score ransomware reconstruction against the synthetic cases' answer keys.

Per case: is it an attack (TP/FP/TN/FN), which chain stages were found
(precision / recall against the stages that really happened), the entry point
(IP, account, computer), each encryption (computer, extension, file count,
start and end time error) and the ransom note name. Compared with a
single-indicator baseline that alarms on any one classic sign.
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from .evaluation import run_case_folder
from .playbooks import ransomware as playbook
from .ransomware import single_indicator_baseline


def evaluate_case(folder: Path) -> dict:
    run = run_case_folder(folder)
    truth = run["truth"]
    pb = playbook.run(run["events"])
    got = {s["stage"] for s in pb["stages"] if s["matched"]}
    exp = set(truth["expected_stages"])
    entry, t_entry = pb["summary"]["entry"], truth["entry"]
    entry_ok = None if t_entry is None else bool(entry) and all(
        (entry.get(k) or None) == (t_entry.get(k) or None) for k in ("ip", "account", "host"))
    enc_rows = []
    for te in truth["encryption"]:
        ge = next((e for e in pb["summary"]["encryption"] if e["host"] == te["host"]), None)
        enc_rows.append({
            "host": te["host"], "found": ge is not None,
            "extension_ok": bool(ge) and ge["extension"] == te["extension"],
            "files_ok": bool(ge) and ge["files"] == te["files"],
            "start_error_s": abs((datetime.fromisoformat(ge["start_utc"]) - datetime.fromisoformat(te["start_utc"])).total_seconds()) if ge else None,
            "end_error_s": abs((datetime.fromisoformat(ge["end_utc"]) - datetime.fromisoformat(te["end_utc"])).total_seconds()) if ge else None,
        })
    notes = [n["name"] for n in pb["summary"]["ransom_notes"]]
    return {
        "case": truth["case"], "summary": truth["summary"], "attack": truth["attack"],
        "events": len(run["events"]), "skipped_files": run["skipped"],
        "matched": pb["matched"], "confidence": pb["confidence"],
        "baseline_alarm": single_indicator_baseline(playbook.records_from_events(run["events"])),
        "stages_expected": sorted(exp), "stages_found": sorted(got),
        "stage_tp": len(got & exp), "stage_found": len(got), "stage_expected": len(exp),
        "entry_ok": entry_ok, "encryption": enc_rows,
        "note_ok": None if truth["ransom_note"] is None else truth["ransom_note"] in notes,
    }


def evaluate(root: Path) -> dict:
    cases = [evaluate_case(d) for d in sorted(Path(root).iterdir()) if (d / "ground_truth.json").exists()]

    def confusion(key):
        out = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
        for c in cases:
            out[("TP" if c[key] else "FN") if c["attack"] else ("FP" if c[key] else "TN")] += 1
        return out
    tp = sum(c["stage_tp"] for c in cases)
    found = sum(c["stage_found"] for c in cases)
    exp = sum(c["stage_expected"] for c in cases)
    encs = [e for c in cases for e in c["encryption"]]
    errs = [e["start_error_s"] for e in encs if e["start_error_s"] is not None] + \
           [e["end_error_s"] for e in encs if e["end_error_s"] is not None]
    return {
        "cases": cases,
        "cyber_trace": confusion("matched"), "baseline": confusion("baseline_alarm"),
        "stages": {"precision": round(tp / found, 3) if found else 1.0, "recall": round(tp / exp, 3) if exp else 1.0,
                   "true_positives": tp, "found": found, "expected": exp},
        "entry_correct": f"{sum(1 for c in cases if c['entry_ok'])}/{sum(1 for c in cases if c['entry_ok'] is not None)}",
        "encryptions_found": f"{sum(e['found'] for e in encs)}/{len(encs)}",
        "encryption_exact": f"{sum(e['extension_ok'] and e['files_ok'] for e in encs)}/{len(encs)}",
        "max_time_error_s": max(errs) if errs else None,
        "notes_correct": f"{sum(1 for c in cases if c['note_ok'])}/{sum(1 for c in cases if c['note_ok'] is not None)}",
    }


def to_markdown(r: dict) -> str:
    ct, b, s = r["cyber_trace"], r["baseline"], r["stages"]
    L = ["## Ransomware reconstruction (synthetic Windows event logs)", "",
         "> Synthetic cases written alongside the rules: perfect scores show the designed scenarios are handled, "
         "not real-world accuracy.", "",
         "| Method | TP | FP | TN | FN |", "|---|---|---|---|---|",
         f"| CyberTrace (attack-chain rules) | {ct['TP']} | {ct['FP']} | {ct['TN']} | {ct['FN']} |",
         f"| Baseline (alarm on any single indicator) | {b['TP']} | {b['FP']} | {b['TN']} | {b['FN']} |", "",
         f"- Attack-chain stages: precision {s['precision']}, recall {s['recall']} ({s['true_positives']} of {s['expected']})",
         f"- Entry point (IP, account, computer) correct: {r['entry_correct']}",
         f"- Encryptions found: {r['encryptions_found']}; extension and file count exact: {r['encryption_exact']}; "
         f"largest start/end time error: {r['max_time_error_s']} s",
         f"- Ransom note identified: {r['notes_correct']}", "",
         "| Case | Kind | Verdict | Baseline | Stages found / expected |", "|---|---|---|---|---|"]
    for c in r["cases"]:
        verdict = ("✔ attack" if c["matched"] else "✘ missed") if c["attack"] else ("✘ false alarm" if c["matched"] else "✔ no alarm")
        base = ("alarm" if c["baseline_alarm"] else "none")
        L.append(f"| {c['case']} | {'attack' if c['attack'] else 'benign'} | {verdict} | {base} | "
                 f"{c['stage_tp']}/{c['stage_expected']} |")
    return "\n".join(L) + "\n"
