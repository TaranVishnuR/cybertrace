"""Score insider-threat detection against a CERT answer key.

Works on the real CERT r4.2 release and on the synthetic copy in
tests/fixtures/synthetic/cert_small (same layout).

Measures (user level: is this person one of the insiders?). The detector's
rules and thresholds are NOT changed by anything here; the ranking measures and
the flag breakdown are computed from the same scores:
  precision / recall / F1 of flagged users
  precision@k with k = number of true insiders (ranking quality)
  recall per scenario
  localisation: share of detected insiders with a flagged day inside the
                incident (days of their answer-key records)
  false alarms on known decoys (synthetic data only)
  average precision and recall within the top 50 / 100 / 200 ranked users
  which patterns and indicators the true and false flags rest on
and the same for a BASELINE of static rules without personal history:
  flag anyone with an after-hours USB connect, or any leak-site / keylogger visit.

Both detector versions (v1, v2; see cybertrace.insider) are scored from ONE
pass over the logs. v1's numbers are reported at the top level as before; v2's
sit under "v2" with the same measures.
"""
from __future__ import annotations

import csv
import json
import os
import pickle
import time
from collections import defaultdict
from datetime import date, datetime
from pathlib import Path

from .cert_format import FILES, columns, header_kind, parse_date, read_file_rows
from .insider import LEAK_RE, KEYLOG_RE, InsiderAnalyzer, is_after_hours


def load_answers(answers: Path, dataset: str) -> dict[str, dict]:
    """{user: {"scenario", "start", "end", "days": set[date]}} for one dataset release."""
    answers = Path(answers)
    out: dict[str, dict] = {}
    want = dataset.lower().lstrip("r")
    with open(answers / "insiders.csv", newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            ds = str(row["dataset"]).strip().lower().lstrip("r")
            if not (ds == want or ds.endswith("-" + want) or ds.endswith(want)):
                continue
            u = row["user"].strip()
            info = out.setdefault(u, {"scenario": int(float(row["scenario"])), "start": row["start"], "end": row["end"],
                                      "days": set(), "details": row["details"].strip()})
            hits = list(answers.rglob(info["details"]))
            if hits:
                with open(hits[0], newline="", encoding="utf-8", errors="replace") as g:
                    for rec in csv.reader(g):
                        if len(rec) > 2:
                            try:
                                info["days"].add(parse_date(rec[2]).date())
                            except ValueError:
                                pass
            if not info["days"]:  # fall back to the start..end range
                s, e = parse_date(row["start"]).date(), parse_date(row["end"]).date()
                info["days"] = {date.fromordinal(o) for o in range(s.toordinal(), e.toordinal() + 1)}
    return out


class _Baseline:
    def __init__(self):
        self.flags: dict[str, set[str]] = defaultdict(set)

    def add(self, a):
        if a.kind == "usb_connect" and is_after_hours(a.ts):
            self.flags[a.user].add("after-hours USB")
        elif a.kind == "http":
            text = f"{a.detail.get('url', '')} {a.detail.get('content', '')[:300]}"
            if LEAK_RE.search(a.detail.get("url", "")):
                self.flags[a.user].add("leak site")
            if KEYLOG_RE.search(text):
                self.flags[a.user].add("keylogger")


def detect_internal_domain(data_dir: Path, sample: int = 20000, default: str = "dtaa.com") -> str:
    """The organisation's own e-mail domain: the most common sender domain in email.csv."""
    p = Path(data_dir) / "email.csv"
    if not p.exists():
        return default
    counts = defaultdict(int)
    with open(p, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        header = next(reader, None) or []
        if header_kind(header) != "email":
            return default
        i = columns("email", header)["from"]
        for n, row in enumerate(reader):
            if n >= sample:
                break
            if i < len(row) and "@" in row[i]:
                counts[row[i].rsplit("@", 1)[1].strip().lower()] += 1
    return max(counts, key=counts.get) if counts else default


def _prf(flagged: set[str], truth: set[str]) -> dict:
    tp = len(flagged & truth)
    p = tp / len(flagged) if flagged else 0.0
    r = tp / len(truth) if truth else 1.0
    return {"precision": round(p, 3), "recall": round(r, 3), "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0,
            "flagged": len(flagged), "true_positives": tp, "insiders": len(truth)}


CHECKPOINT_FORMAT = 1


def evaluate(data_dir: Path, answers_dir: Path, dataset: str = "4.2", *, skip: tuple[str, ...] = (),
             internal_domain: str | None = None, versions: tuple[str, ...] = ("v1", "v2"), progress=None,
             checkpoint: Path | None = None, checkpoint_every: int = 5_000_000) -> dict:
    """Score the detector(s). With `checkpoint`, the reading state is saved to that file every
    `checkpoint_every` rows and after each log file, and a later call with the same file continues from
    there (for long runs on machines that may restart). Scoring itself is unchanged by this."""
    t0 = time.time()
    truth = load_answers(answers_dir, dataset)
    internal_domain = internal_domain or detect_internal_domain(data_dir)
    meta = {"format": CHECKPOINT_FORMAT, "data_dir": str(Path(data_dir).resolve()), "dataset": dataset,
            "skip": sorted(skip), "internal_domain": internal_domain}
    analyzer, base, users_seen, rows = InsiderAnalyzer(internal_domain), _Baseline(), set(), 0
    done_files, resume_file, resume_row, elapsed_before = [], None, 0, 0.0
    checkpoint = Path(checkpoint) if checkpoint else None
    if checkpoint and checkpoint.exists():
        with open(checkpoint, "rb") as f:
            st = pickle.load(f)
        if st["meta"] != meta:
            raise ValueError(f"checkpoint {checkpoint} was made for a different run: {st['meta']}; "
                             f"delete it or use another file")
        analyzer, base, users_seen, rows = st["analyzer"], st["base"], st["users_seen"], st["rows"]
        done_files, resume_file, resume_row = st["done_files"], st["file"], st["row_in_file"]
        elapsed_before = st["elapsed"]
        if progress:
            progress(f"resuming from checkpoint: files done {done_files}, "
                     f"{resume_file or '-'} at row {resume_row:,}, {rows:,} activities so far")

    def save(file_name, row_in_file, label=None):
        if not checkpoint:
            return
        tmp = checkpoint.with_suffix(checkpoint.suffix + ".tmp")
        with open(tmp, "wb") as f:
            pickle.dump({"meta": meta, "analyzer": analyzer, "base": base, "users_seen": users_seen, "rows": rows,
                         "done_files": done_files, "file": file_name, "row_in_file": row_in_file,
                         "elapsed": elapsed_before + time.time() - t0}, f, protocol=pickle.HIGHEST_PROTOCOL)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, checkpoint)
        if progress:
            progress(f"checkpoint saved ({label or f'{file_name} row {row_in_file:,}'})")

    for name in FILES:
        p = Path(data_dir) / name
        if name in skip or not p.exists() or name in done_files:
            continue
        start = resume_row if name == resume_file else 0
        n = start
        for n, a in read_file_rows(p, skip_rows=start):
            if a is not None:
                analyzer.add(a)
                base.add(a)
                users_seen.add(a.user)
                rows += 1
            if progress and n % 1_000_000 == 0:
                progress(f"{name}: {n:,} rows")
            if checkpoint and n % checkpoint_every == 0:
                save(name, n)
        if progress:
            progress(f"{name}: {n:,} rows done")
        done_files.append(name)
        save(None, 0, label=f"{name} finished")
    t0 -= elapsed_before   # report total reading time across resumed runs
    decoys_file = Path(answers_dir) / "decoys.json"
    decoys = {u for v in json.loads(decoys_file.read_text()).values() for u in v} if decoys_file.exists() else set()
    blocks = {v: _score(analyzer.analyse(v), truth, users_seen, base, decoys) for v in versions}
    out = {"dataset": dataset, "data_dir": str(data_dir), "skipped_files": list(skip), "internal_domain": internal_domain,
           "rows": rows, "users": len(users_seen), "seconds": round(time.time() - t0, 1),
           "baseline": _prf(set(base.flags), set(truth))}
    first = versions[0]
    out.update(blocks[first])
    out["detector_version"] = first
    for v in versions[1:]:
        out[v] = blocks[v]
    return out


def _score(results: list[dict], truth: dict, users_seen: set[str], base: _Baseline, decoys: set[str]) -> dict:
    flagged = {r["user"] for r in results if r["flagged"]}
    truth_users = set(truth)
    ranked = [r["user"] for r in results]
    k = len(truth_users)
    p_at_k = round(len(set(ranked[:k]) & truth_users) / k, 3) if k else None

    per_scenario = {}
    for scen in sorted({v["scenario"] for v in truth.values()}):
        us = {u for u, v in truth.items() if v["scenario"] == scen}
        per_scenario[str(scen)] = {"insiders": len(us), "detected": len(us & flagged),
                                   "recall": round(len(us & flagged) / len(us), 3),
                                   "baseline_detected": len(us & set(base.flags))}
    by_user = {r["user"]: r for r in results}
    localised = sum(1 for u in truth_users & flagged
                    if {date.fromisoformat(d) for d in by_user[u]["flagged_days"]} & truth[u]["days"])

    # ranking measures, from the same scores (users with no indicator score 0 and rank last)
    scores = {r["user"]: r["score"] for r in results}
    ranking = sorted(users_seen, key=lambda u: (-scores.get(u, 0.0), u))
    hits, precisions = 0, []
    for i, u in enumerate(ranking, start=1):
        if u in truth_users:
            hits += 1
            precisions.append(hits / i)
    avg_precision = round(sum(precisions) / len(truth_users), 3) if truth_users else None
    recall_at = {n: round(len(set(ranking[:n]) & truth_users) / len(truth_users), 3) for n in (50, 100, 200) if truth_users}
    rank_of = {u: i for i, u in enumerate(ranking, start=1)}
    insider_ranks = sorted(rank_of[u] for u in truth_users if u in rank_of)

    # what drives the flags: patterns and indicator kinds among true and false positives
    def breakdown(users: set[str]) -> dict:
        pat, ind = defaultdict(int), defaultdict(int)
        for u in users:
            r = by_user[u]
            for p in (r["patterns"] or [{"pattern": "none"}]):
                pat[p["pattern"]] += 1
            for kind in {i["indicator"] for i in r["indicators"]}:
                ind[kind] += 1
        return {"patterns": dict(sorted(pat.items())), "indicators": dict(sorted(ind.items(), key=lambda x: (-x[1], x[0])))}

    top = []
    for r in results[:max(k * 2, 10)]:
        top.append({"user": r["user"], "score": r["score"], "flagged": r["flagged"], "insider": r["user"] in truth_users,
                    "scenario": truth.get(r["user"], {}).get("scenario"),
                    "patterns": [p["pattern"] for p in r["patterns"]], "departed": r["departed"],
                    "reasons": [f"{i['day']}: {i['reason']}" for i in r["indicators"][:4]]})
    return {
        "detector": _prf(flagged, truth_users), "precision_at_k": p_at_k, "k": k,
        "per_scenario": per_scenario,
        "localised": f"{localised}/{len(truth_users & flagged)}",
        "decoy_false_alarms": sorted(decoys & flagged) if decoys else None,
        "missed": sorted(truth_users - flagged),
        "average_precision": avg_precision, "recall_at": recall_at,
        "insider_rank_median": insider_ranks[len(insider_ranks) // 2] if insider_ranks else None,
        "flag_drivers": {"true_positives": breakdown(flagged & truth_users),
                         "false_positives": breakdown(flagged - truth_users)},
        "user_scores": [{"user": r["user"], "score": r["score"], "flagged": r["flagged"], "insider": r["user"] in truth_users,
                         "scenario": truth.get(r["user"], {}).get("scenario"),
                         "patterns": [p["pattern"] for p in r["patterns"]],
                         "indicators": sorted({i["indicator"] for i in r["indicators"]}), "departed": r["departed"]}
                        for r in results],
        "false_positives": sorted(flagged - truth_users)[:50],
        "top": top,
    }


VERSION_LABEL = {"v1": "CyberTrace v1 (personal baselines + scenario patterns; untuned)",
                 "v2": "CyberTrace v2 (capped repeats; a flag needs an action; P4)"}


def to_markdown(r: dict) -> str:
    first = r.get("detector_version", "v1")
    L = [f"## Insider threat: {r['dataset']} ({r['users']} users, {r['rows']:,} log rows, {r['seconds']} s)", ""]
    if r["skipped_files"]:
        L += [f"> Skipped files: {', '.join(r['skipped_files'])}; indicators that need them could not fire.", ""]
    others = [v for v in ("v1", "v2") if v != first and v in r]
    b = r["baseline"]
    L += ["| Method | Flagged | Precision | Recall | F1 |", "|---|---|---|---|---|"]
    for v, blk in [(first, r)] + [(v, r[v]) for v in others]:
        d = blk["detector"]
        L.append(f"| {VERSION_LABEL.get(v, v)} | {d['flagged']} | {d['precision']} | {d['recall']} | {d['f1']} |")
    L.append(f"| Baseline (static rules, no personal history) | {b['flagged']} | {b['precision']} | {b['recall']} | {b['f1']} |")
    if others:
        L += ["", "> v2 was written after seeing v1's r4.2 results, so its r4.2 numbers are in-sample. "
                  "Its fair test is a release it was not designed on (e.g. r5.2)."]
    for v, blk in [(first, r)] + [(v, r[v]) for v in others]:
        L += ["", f"### {VERSION_LABEL.get(v, v)}", ""] + _block_markdown(blk, r["users"])
    return "\n".join(L) + "\n"


def _block_markdown(r: dict, users: int) -> list[str]:
    L = [f"- Precision@{r['k']} (top-{r['k']} ranked users that are insiders): **{r['precision_at_k']}**",
         f"- Detected insiders with a flagged day inside their incident: {r['localised']}"]
    if r["decoy_false_alarms"] is not None:
        L.append(f"- False alarms on planted decoys: {len(r['decoy_false_alarms'])}"
                 + (f" ({', '.join(r['decoy_false_alarms'])})" if r["decoy_false_alarms"] else ""))
    if r.get("recall_at"):
        L += ["", "Ranking (for an investigator reviewing the highest-scoring users first):", "",
              "| Average precision | Insiders in top 50 | top 100 | top 200 | Median insider rank |", "|---|---|---|---|---|",
              f"| {r['average_precision']} | {r['recall_at'].get(50)} | {r['recall_at'].get(100)} | "
              f"{r['recall_at'].get(200)} | {r['insider_rank_median']} of {users} |"]
    if r.get("flag_drivers"):
        tp, fp = r["flag_drivers"]["true_positives"], r["flag_drivers"]["false_positives"]
        pats = sorted(set(tp["patterns"]) | set(fp["patterns"]))
        L += ["", "What the flags rest on (users can have several patterns):", "",
              "| Pattern | Insiders flagged | Non-insiders flagged |", "|---|---|---|"]
        L += [f"| {p} | {tp['patterns'].get(p, 0)} | {fp['patterns'].get(p, 0)} |" for p in pats]
        kinds = sorted(set(tp["indicators"]) | set(fp["indicators"]), key=lambda k: (-fp["indicators"].get(k, 0), -tp["indicators"].get(k, 0), k))
        L += ["", "| Indicator present | Insiders flagged | Non-insiders flagged |", "|---|---|---|"]
        L += [f"| {k} | {tp['indicators'].get(k, 0)} | {fp['indicators'].get(k, 0)} |" for k in kinds]
    L += ["", "| Scenario | Insiders | Detected (CyberTrace) | Detected (baseline) |", "|---|---|---|---|"]
    for s, v in r["per_scenario"].items():
        L.append(f"| {s} | {v['insiders']} | {v['detected']} ({v['recall']}) | {v['baseline_detected']} |")
    if r["missed"]:
        L += ["", f"Missed insiders: {', '.join(r['missed'][:30])}{' …' if len(r['missed']) > 30 else ''}"]
    return L
