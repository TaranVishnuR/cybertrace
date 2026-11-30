"""Run the Windows event log parser and ransomware rules over real log files.

For a sanity check on real data, e.g. the public EVTX-ATTACK-SAMPLES collection
(github.com/sbousseaden/EVTX-ATTACK-SAMPLES): each file there records one attack
technique, so a file about shadow-copy deletion should trigger
"recovery_inhibited", one about log clearing "defense_evasion", and so on.

Usage (from backend/; .evtx needs `pip install python-evtx`):
    python scripts/scan_event_logs.py "C:/path/to/EVTX-ATTACK-SAMPLES" [--limit 200]
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

from cybertrace.adapters import windows_events  # noqa: E402
from cybertrace.ransomware import analyse  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder")
    ap.add_argument("--limit", type=int, default=500)
    ap.add_argument("--details", action="store_true", help="print the reason behind each stage found")
    args = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    files = sorted(p for p in Path(args.folder).rglob("*") if p.suffix.lower() in (".evtx", ".xml"))[: args.limit]
    totals, failed, alarms = Counter(), 0, []
    for p in files:
        try:
            drafts = windows_events.parse(p)
        except Exception as exc:  # report and continue: real collections contain odd files
            failed += 1
            print(f"{p.relative_to(args.folder)}: could not read ({exc.__class__.__name__}: {str(exc)[:80]})")
            continue
        recs = [{"time": d.timestamp, "event_id": d.attributes["event_id"], "family": d.attributes["family"],
                 "channel": d.attributes["channel"], "computer": d.attributes["computer"],
                 "fields": d.attributes["fields"], "action": d.action, "ref": str(d.locator["record"])} for d in drafts]
        r = analyse(recs) if recs else {"stages": []}
        stages = [s["stage"] for s in r["stages"] if s["matched"]]
        totals.update(stages)
        verdict = f"  >>> RANSOMWARE ALARM ({r['confidence']})" if r.get("matched") else ""
        if r.get("matched"):
            alarms.append(str(p.relative_to(args.folder)))
        print(f"{p.relative_to(args.folder)}: {len(recs)} events; stages: {', '.join(stages) or '-'}{verdict}")
        if args.details:
            for s in r["stages"]:
                if s["matched"]:
                    for note in s["notes"][:3]:
                        print(f"    {s['stage']}: {note[:200]}")
    print(f"\n{len(files)} files, {failed} unreadable. Files per stage: {dict(totals)}")
    print(f"Ransomware alarms (full attack chain): {len(alarms)} file(s)" + (": " + "; ".join(alarms) if alarms else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
