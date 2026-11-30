"""Evaluate the whole synthetic suite and produce report-ready tables.

aggregate() combines per-case results (cybertrace.evaluation.evaluate) into
micro-averaged precision/recall (summing true positives, found and expected
over all cases), plus timeline, window, playbook and traceability figures.

ocr_robustness() re-runs the screenshot parser on degraded copies of every
screenshot (downscaled, JPEG-compressed, blurred) and measures how many
identifiers and message times survive. Unlike the rest of the suite, these
numbers are not designed in: they measure Tesseract on noisy images.
"""
from __future__ import annotations

import csv
import io
import json
import statistics
import tempfile
from collections import Counter
from pathlib import Path

from .entities import extract_entities, normalize_value
from .evaluation import run_and_evaluate


def _micro(results: list[dict], key: str) -> dict:
    tp = sum(r[key]["true_positives"] for r in results)
    found = sum(r[key]["found"] for r in results)
    expected = sum(r[key]["expected"] for r in results)
    p = tp / found if found else (1.0 if not expected else 0.0)
    rec = tp / expected if expected else 1.0
    f1 = 2 * p * rec / (p + rec) if p + rec else 0.0
    return {"precision": round(p, 3), "recall": round(rec, 3), "f1": round(f1, 3),
            "true_positives": tp, "found": found, "expected": expected}


def evaluate_cases(case_dirs: list[Path]) -> list[dict]:
    return [run_and_evaluate(Path(d)) for d in case_dirs]


def aggregate(results: list[dict]) -> dict:
    fraud = [r for r in results if (r.get("playbook") or {}).get("expected_match", True)]
    timed = [r for r in fraud if int(r["steps_matched"].split("/")[1]) >= 2]
    windows = [w for r in results for w in r["date_only_windows"]]
    pbs = [r["playbook"] for r in results if r.get("playbook")]
    conf = Counter()
    for pb in pbs:
        conf[("TP" if pb["matched"] else "FN") if pb["expected_match"] else ("FP" if pb["matched"] else "TN")] += 1
    payee_tp = sum(pb["payees"]["true_positives"] for pb in pbs)
    payee_found = sum(pb["payees"]["found"] for pb in pbs)
    payee_exp = sum(pb["payees"]["expected"] for pb in pbs)
    trace_checked = sum(r["traceability"]["checked"] for r in results)
    trace_ok = sum(r["traceability"]["exact"] for r in results)
    ent_txt = [r["entity_recall_text"] for r in results if r.get("entity_recall_text") is not None]
    ent_ocr = [r["entity_recall_ocr"] for r in results if r.get("entity_recall_ocr") is not None]
    return {
        "cases": len(results), "fraud_cases": len(fraud), "benign_cases": len(results) - len(fraud),
        "files": sum(r["files"] for r in results), "events": sum(r["events"] for r in results),
        "links": _micro(results, "links"),
        "links_without_normalisation": _micro(results, "links_without_normalisation"),
        "entity_recall_text_mean": round(statistics.mean(ent_txt), 3) if ent_txt else None,
        "entity_recall_ocr_mean": round(statistics.mean(ent_ocr), 3) if ent_ocr else None,
        "kendall_tau_mean": round(statistics.mean(r["timeline_kendall_tau"] for r in timed), 3) if timed else None,
        "kendall_tau_naive_mean": round(statistics.mean(r["timeline_kendall_tau_naive_baseline"] for r in timed), 3)
        if timed else None,
        "kendall_tau_min": min((r["timeline_kendall_tau"] for r in timed), default=None),
        "windows": {"count": len(windows), "contain_true_time": sum(w["contains_true_time"] for w in windows),
                    "median_width_minutes": statistics.median(w["width_minutes"] for w in windows) if windows else None,
                    "max_width_minutes": max((w["width_minutes"] for w in windows), default=None)},
        "conflicts": _micro(results, "conflicts"),
        "gaps": _micro(results, "gaps"),
        "playbook_cases": dict(conf),
        "playbook_payees": {"precision": round(payee_tp / payee_found, 3) if payee_found else 1.0,
                            "recall": round(payee_tp / payee_exp, 3) if payee_exp else 1.0,
                            "true_positives": payee_tp, "expected": payee_exp},
        "loss_exact": f"{sum(1 for pb in pbs if pb['loss_correct'])}/{sum(1 for pb in pbs if pb['expected_match'])}",
        "traceability": {"checked": trace_checked, "exact": trace_ok,
                         "rate": round(trace_ok / trace_checked, 3) if trace_checked else 1.0},
    }


# --------------------------------------------------------------- OCR study
DEGRADATIONS = {
    "original": [],
    "downscale 60%": [("scale", 0.6)],
    "downscale 45%": [("scale", 0.45)],
    "JPEG quality 30": [("jpeg", 30)],
    "60% + JPEG 40 + blur": [("scale", 0.6), ("jpeg", 40), ("blur", 0.8)],
}


def _degrade(img, steps):
    from PIL import Image, ImageFilter
    for kind, arg in steps:
        if kind == "scale":
            img = img.resize((int(img.width * arg), int(img.height * arg)), Image.BILINEAR)
        elif kind == "jpeg":
            buf = io.BytesIO()
            img.save(buf, "JPEG", quality=arg)
            img = Image.open(io.BytesIO(buf.getvalue())).convert("RGB")
        elif kind == "blur":
            img = img.filter(ImageFilter.GaussianBlur(arg))
    return img


def ocr_robustness(case_dirs: list[Path]) -> dict:
    """Entity recall, bubble count and time accuracy of screenshot OCR under degradation."""
    from PIL import Image

    from .adapters import screenshot

    if screenshot.unavailable():
        return {"skipped": screenshot.unavailable()}
    shots = []
    for d in case_dirs:
        truth = json.loads((Path(d) / "ground_truth.json").read_text(encoding="utf-8"))
        for fname in truth.get("ocr_files", []):
            gold = {(e["type"], e["value"]) for e in truth["key_entities"] if fname in e["appears_in"]}
            shots.append((Path(d) / fname, gold, truth["ocr_expected"][fname]))
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for label, steps, enlarge in [(l, st, e) for l, st in DEGRADATIONS.items() for e in (False, True)]:
            ent_tp = ent_exp = ent_found = bub_ok = times_ok = times_exp = 0
            confs = []
            for path, gold, exp in shots:
                with Image.open(path) as im:
                    img = _degrade(im.convert("RGB"), steps)
                out = Path(tmp) / f"{path.stem}.png"
                img.save(out)
                evs = screenshot.parse(out, enlarge_below=500 if enlarge else 0)
                got = set()
                for e in evs:
                    got |= {(x.type, x.value) for x in extract_entities(e.text)}
                    got |= {(x["type"], normalize_value(x["type"], x["value"])) for x in e.extra_entities}
                    if e.attributes.get("ocr", {}).get("mean_conf") is not None:
                        confs.append(e.attributes["ocr"]["mean_conf"])
                ent_tp += len(gold & got)
                ent_exp += len(gold)
                ent_found += len(got)
                bub_ok += len(evs) == exp["bubbles"]
                found_times = Counter(e.timestamp.strftime("%H:%M") for e in evs if e.timestamp)
                want = Counter(exp["times"])
                times_ok += sum((found_times & want).values())
                times_exp += sum(want.values())
            rows.append({"condition": label, "enlarge_small_images": enlarge, "screenshots": len(shots),
                         "entity_recall": round(ent_tp / ent_exp, 3) if ent_exp else None,
                         "entity_precision": round(ent_tp / ent_found, 3) if ent_found else None,
                         "bubble_count_exact": f"{bub_ok}/{len(shots)}",
                         "times_recovered": round(times_ok / times_exp, 3) if times_exp else None,
                         "mean_ocr_confidence": round(statistics.mean(confs), 1) if confs else None})
    return {"engine": f"tesseract {screenshot._tesseract().get_tesseract_version()}", "rows": rows}


# ------------------------------------------------------------------ output
def write_outputs(results: list[dict], agg: dict, ocr: dict, out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {"json": out_dir / "results.json", "csv": out_dir / "per_case.csv", "md": out_dir / "summary.md"}
    paths["json"].write_text(json.dumps({"aggregate": agg, "ocr_robustness": ocr, "cases": results},
                                        indent=2, default=str) + "\n", encoding="utf-8", newline="\n")
    cols = ["case", "files", "events", "link_precision", "link_recall", "link_recall_no_normalisation",
            "entity_recall_text", "entity_recall_ocr", "steps", "kendall_tau", "kendall_tau_naive",
            "windows_ok", "conflicts_expected", "conflicts_found_correct", "gaps_expected", "gaps_found_correct",
            "playbook_expected", "playbook_matched", "confidence", "payee_recall", "loss_correct", "traceability"]
    with open(paths["csv"], "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(cols)
        for r in results:
            pb = r.get("playbook") or {}
            w.writerow([r["case"], r["files"], r["events"], r["links"]["precision"], r["links"]["recall"],
                        r["links_without_normalisation"]["recall"], r.get("entity_recall_text"),
                        r.get("entity_recall_ocr"), r["steps_matched"], r["timeline_kendall_tau"],
                        r["timeline_kendall_tau_naive_baseline"],
                        f"{sum(x['contains_true_time'] for x in r['date_only_windows'])}/{len(r['date_only_windows'])}",
                        r["conflicts"]["expected"], r["conflicts"]["true_positives"], r["gaps"]["expected"],
                        r["gaps"]["true_positives"], pb.get("expected_match"), pb.get("matched"),
                        pb.get("confidence"), (pb.get("payees") or {}).get("recall"), pb.get("loss_correct"),
                        r["traceability"]["rate"]])
    paths["md"].write_text(to_markdown(results, agg, ocr), encoding="utf-8", newline="\n")
    return paths


def to_markdown(results: list[dict], agg: dict, ocr: dict) -> str:
    a = agg
    pc = a["playbook_cases"]
    L = ["# CyberTrace evaluation results", "",
         f"{a['cases']} synthetic cases ({a['fraud_cases']} fraud, {a['benign_cases']} benign), "
         f"{a['files']} evidence files, {a['events']} events.", "",
         "> All cases are synthetic and were written by the same team that built the detectors, so perfect "
         "scores show the system handles the designed scenarios; they are not real-world accuracy. "
         "The OCR robustness study is the exception: it measures Tesseract on degraded images.", ""]
    skipped = [f"{r['case']}/{name}" for r in results for name in r.get("skipped_files", {})]
    if skipped:
        L += [f"> **Warning: {len(skipped)} evidence file(s) could not be read on this machine** "
              f"({', '.join(skipped)}); scores below are incomplete. Usually this means Tesseract is not installed.", ""]
    L += [
         "## Overall (micro-averaged over all cases)", "",
         "| Measure | Result |", "|---|---|",
         f"| Cross-file links: precision / recall / F1 | {a['links']['precision']} / {a['links']['recall']} / {a['links']['f1']} "
         f"({a['links']['true_positives']} of {a['links']['expected']}) |",
         f"| Links found **without** identifier normalisation (recall) | {a['links_without_normalisation']['recall']} |",
         f"| Key entity recall: text files / screenshots (OCR) | {a['entity_recall_text_mean']} / {a['entity_recall_ocr_mean']} |",
         f"| Timeline order, mean Kendall τ (Phase 3) / naive baseline | {a['kendall_tau_mean']} / {a['kendall_tau_naive_mean']} |",
         f"| Date-only debits whose inferred window contains the true time | {a['windows']['contain_true_time']}/{a['windows']['count']} "
         f"(median width {a['windows']['median_width_minutes']:.0f} min, widest {a['windows']['max_width_minutes']:.0f} min) |",
         f"| Planted conflicts: precision / recall | {a['conflicts']['precision']} / {a['conflicts']['recall']} "
         f"({a['conflicts']['true_positives']} of {a['conflicts']['expected']}) |",
         f"| Planted gaps: precision / recall | {a['gaps']['precision']} / {a['gaps']['recall']} "
         f"({a['gaps']['true_positives']} of {a['gaps']['expected']}) |",
         f"| Fraud playbook, case level: TP / FP / TN / FN | {pc.get('TP', 0)} / {pc.get('FP', 0)} / {pc.get('TN', 0)} / {pc.get('FN', 0)} |",
         f"| Payee UPI IDs for freeze requests: precision / recall | {a['playbook_payees']['precision']} / {a['playbook_payees']['recall']} |",
         f"| Total loss computed exactly | {a['loss_exact']} |",
         f"| Traceability (cited offsets re-open exactly) | {a['traceability']['exact']}/{a['traceability']['checked']} |",
         "", "## Per case", "",
         "| Case | Files | Links P/R | Links R (no norm.) | τ / naive | Windows | Conflicts | Gaps | Playbook |",
         "|---|---|---|---|---|---|---|---|---|"]
    for r in results:
        pb = r.get("playbook") or {}
        verdict = "—"
        if pb:
            verdict = (("✔ match" if pb["matched"] else "✘ missed") if pb["expected_match"]
                       else ("✘ false alarm" if pb["matched"] else "✔ no match"))
        w = r["date_only_windows"]
        L.append(f"| {r['case']} | {r['files']} | {r['links']['precision']}/{r['links']['recall']} | "
                 f"{r['links_without_normalisation']['recall']} | {r['timeline_kendall_tau']} / "
                 f"{r['timeline_kendall_tau_naive_baseline']} | {sum(x['contains_true_time'] for x in w)}/{len(w)} | "
                 f"{r['conflicts']['true_positives']}/{r['conflicts']['expected']} | "
                 f"{r['gaps']['true_positives']}/{r['gaps']['expected']} | {verdict} |")
    if ocr.get("rows"):
        L += ["", f"## OCR robustness ({ocr['engine']}, {ocr['rows'][0]['screenshots']} screenshots)", "",
              "| Condition | Enlarge small images | Entity recall | Entity precision | Bubbles counted exactly | Message times recovered | Mean OCR confidence |",
              "|---|---|---|---|---|---|---|"]
        for o in ocr["rows"]:
            L.append(f"| {o['condition']} | {'yes' if o['enlarge_small_images'] else 'no'} | {o['entity_recall']} | {o['entity_precision']} | {o['bubble_count_exact']} | "
                     f"{o['times_recovered']} | {o['mean_ocr_confidence']} |")
    elif ocr.get("skipped"):
        L += ["", f"OCR robustness study skipped: {ocr['skipped']}"]
    return "\n".join(L) + "\n"
