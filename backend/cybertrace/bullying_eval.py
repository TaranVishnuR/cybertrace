"""Score cyberbullying analysis against the synthetic cases' answer keys, and messages against a public dataset.

Three levels, each compared with a keyword baseline (any listed word = abuse):
  case       is this harassment at all?            (TP / FP / TN / FN)
  offender   who is harassing the victim?          (precision / recall over senders)
  message    is this message abusive?              (precision / recall / F1)
plus chain-stage precision / recall.

The message classifier is a word / phrase list with context rules, so it should
also be tried on a public labelled dataset (score_csv) to see how far it is from
the designed-in synthetic results.
"""
from __future__ import annotations

import csv
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path

from .abuse import classify, keyword_hit
from .evaluation import run_case_folder
from .playbooks import cyberbullying as playbook


def _prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else (1.0 if not fn else 0.0)
    r = tp / (tp + fn) if tp + fn else 1.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 3), "recall": round(r, 3),
            "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0}


def _match_messages(truth_msgs: list[dict], msgs: list[dict]) -> list[tuple[dict, dict | None]]:
    """Pair answer-key messages with ingested ones by file + minute, in order (OCR text may differ)."""
    q = defaultdict(deque)
    for m in sorted(msgs, key=lambda m: (m["time"], int(m["id"]) if m["id"].isdigit() else m["id"])):
        q[(m["source"], m["time"].strftime("%Y-%m-%d %H:%M"))].append(m)
    out = []
    for t in truth_msgs:
        key = (t["file"], datetime.fromisoformat(t["time"]).astimezone(msgs[0]["time"].tzinfo).strftime("%Y-%m-%d %H:%M")
               if msgs else "")
        out.append((t, q[key].popleft() if q.get(key) else None))
    return out


def evaluate_case(folder: Path) -> dict:
    run = run_case_folder(folder)
    truth = run["truth"]
    msgs = playbook.messages_from_events(run["events"])
    pb = playbook.run(run["events"], complaint=truth["complaint"])
    verdicts = pb["message_verdicts"]
    pairs = _match_messages(truth["messages"], msgs)
    msg_rows = [{"text": t["text"], "truth": t["abusive"], "found": m is not None,
                 "system": bool(m) and verdicts[m["id"]]["abusive"],
                 "baseline": bool(m) and keyword_hit(m["text"])} for t, m in pairs]

    def norm(s):  # screenshots: the offender is the contact named in the header
        return (s or "").strip().lower()
    victim_names = {norm(truth["victim"]), "owner"}
    got_off = {norm(o) for o in pb["summary"]["offenders"]}
    exp_off = {norm(o) for o in truth["offenders"]}
    base_off = {norm(m["sender"]) for m in msgs if keyword_hit(m["text"])} - victim_names
    base_off = {s for s in base_off if not s.startswith("phone owner")}
    got = {s["stage"] for s in pb["stages"] if s["matched"]}
    exp = set(truth["expected_stages"])
    return {
        "case": truth["case"], "summary": truth["summary"], "harassment": truth["harassment"],
        "messages": len(truth["messages"]), "messages_found": sum(r["found"] for r in msg_rows),
        "skipped_files": run["skipped"],
        "matched": pb["matched"], "confidence": pb["confidence"],
        "baseline_alarm": any(keyword_hit(m["text"]) for m in msgs),
        "victim": pb["summary"]["victim"], "victim_expected": truth["victim"],
        "offenders_found": sorted(got_off), "offenders_expected": sorted(exp_off), "offenders_baseline": sorted(base_off),
        "off_tp": len(got_off & exp_off), "off_fp": len(got_off - exp_off), "off_fn": len(exp_off - got_off),
        "base_off_tp": len(base_off & exp_off), "base_off_fp": len(base_off - exp_off), "base_off_fn": len(exp_off - base_off),
        "stages_found": sorted(got), "stages_expected": sorted(exp),
        "stage_tp": len(got & exp), "stage_fp": len(got - exp), "stage_fn": len(exp - got),
        "message_rows": msg_rows,
    }


def evaluate(root: Path) -> dict:
    cases = [evaluate_case(d) for d in sorted(Path(root).iterdir()) if (d / "ground_truth.json").exists()]

    def confusion(key):
        out = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
        for c in cases:
            out[("TP" if c[key] else "FN") if c["harassment"] else ("FP" if c[key] else "TN")] += 1
        return out

    def msg(key):
        rows = [r for c in cases for r in c["message_rows"]]
        return _prf(sum(r[key] and r["truth"] for r in rows), sum(r[key] and not r["truth"] for r in rows),
                    sum(not r[key] and r["truth"] for r in rows))
    s = lambda k: sum(c[k] for c in cases)
    return {
        "cases": cases,
        "case_level": {"system": confusion("matched"), "baseline": confusion("baseline_alarm")},
        "offender_level": {"system": _prf(s("off_tp"), s("off_fp"), s("off_fn")),
                           "baseline": _prf(s("base_off_tp"), s("base_off_fp"), s("base_off_fn"))},
        "message_level": {"system": msg("system"), "baseline": msg("baseline"),
                          "messages": sum(c["messages"] for c in cases),
                          "found": sum(c["messages_found"] for c in cases)},
        "stages": _prf(s("stage_tp"), s("stage_fp"), s("stage_fn")),
        "victim_correct": sum(c["victim"].split(" (")[0].lower() == c["victim_expected"].lower() for c in cases),
    }


def score_csv(path: Path, text_col: str, label_col: str, *, positive: set[str] | None = None,
              limit: int | None = None) -> dict:
    """Message-level scores on a labelled CSV (e.g. a public toxic-comment / cyberbullying dataset).

    A row is positive when its label (lower-cased) is in `positive`; by default any value other than
    0 / false / no / none / not_cyberbullying / '' counts as positive.
    """
    negatives = {"0", "0.0", "false", "no", "none", "not_cyberbullying", "notcb", "non-toxic", "nontoxic", ""}
    tp = fp = fn = tn = 0
    btp = bfp = bfn = 0
    errors = {"false_positives": [], "false_negatives": []}
    with open(path, encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        missing = [c for c in (text_col, label_col) if c not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"column(s) {missing} not in {reader.fieldnames}")
        for n, row in enumerate(reader):
            if limit and n >= limit:
                break
            lab = (row[label_col] or "").strip().lower()
            truth = lab in positive if positive else lab not in negatives
            text = row[text_col] or ""
            sysv, base = classify(text).abusive, keyword_hit(text)
            tp += sysv and truth; fp += sysv and not truth; fn += (not sysv) and truth; tn += (not sysv) and not truth
            btp += base and truth; bfp += base and not truth; bfn += (not base) and truth
            if sysv and not truth and len(errors["false_positives"]) < 10:
                errors["false_positives"].append(text[:160])
            if truth and not sysv and len(errors["false_negatives"]) < 10:
                errors["false_negatives"].append(text[:160])
    return {"rows": tp + fp + fn + tn, "positives": tp + fn, "system": _prf(tp, fp, fn),
            "baseline": _prf(btp, bfp, bfn), "examples": errors}


def to_markdown(r: dict) -> str:
    f = lambda d: f"P {d['precision']:.2f} / R {d['recall']:.2f} / F1 {d['f1']:.2f} (TP {d['tp']}, FP {d['fp']}, FN {d['fn']})"
    cm = lambda d: f"TP {d['TP']}, FP {d['FP']}, TN {d['TN']}, FN {d['FN']}"
    lines = ["# Cyberbullying analysis: synthetic suite", "",
             "Synthetic cases are designed with the rules in mind, so these numbers show the rules work as intended, "
             "not how they perform on real chats. See the public-dataset message scores for that.", "",
             "| Level | CyberTrace | Keyword baseline |", "|---|---|---|",
             f"| Case (harassment?) | {cm(r['case_level']['system'])} | {cm(r['case_level']['baseline'])} |",
             f"| Offender | {f(r['offender_level']['system'])} | {f(r['offender_level']['baseline'])} |",
             f"| Message | {f(r['message_level']['system'])} | {f(r['message_level']['baseline'])} |", "",
             f"Chain stages: {f(r['stages'])}. Victim identified in {r['victim_correct']}/{len(r['cases'])} cases. "
             f"Messages read: {r['message_level']['found']}/{r['message_level']['messages']} (screenshots via OCR).", "",
             "| Case | Summary | Flagged | Baseline | Offenders found | Expected | Baseline offenders |", "|---|---|---|---|---|---|---|"]
    for c in r["cases"]:
        lines.append(f"| {c['case']} | {c['summary']} | {c['matched']} | {c['baseline_alarm']} | "
                     f"{', '.join(c['offenders_found']) or '—'} | {', '.join(c['offenders_expected']) or '—'} | "
                     f"{', '.join(c['offenders_baseline']) or '—'} |")
    misses = [(c["case"], m) for c in r["cases"] for m in c["message_rows"] if m["truth"] != m["system"]]
    if misses:
        lines += ["", "Message errors:", ""]
        lines += [f"- {case}: {'missed' if m['truth'] else 'false alarm'}: \"{m['text'][:90]}\"" for case, m in misses]
    return "\n".join(lines) + "\n"


def csv_to_markdown(r: dict, path: str) -> str:
    f = lambda d: f"P {d['precision']:.3f} / R {d['recall']:.3f} / F1 {d['f1']:.3f}"
    lines = [f"# Message classifier on {Path(path).name}", "",
             f"{r['rows']} messages, {r['positives']} labelled abusive.", "",
             f"- CyberTrace classifier: {f(r['system'])} (TP {r['system']['tp']}, FP {r['system']['fp']}, FN {r['system']['fn']})",
             f"- Keyword baseline:      {f(r['baseline'])}", "", "Sample false positives:", ""]
    lines += [f"- {t}" for t in r["examples"]["false_positives"]] + ["", "Sample misses:", ""]
    lines += [f"- {t}" for t in r["examples"]["false_negatives"]]
    return "\n".join(lines) + "\n"
