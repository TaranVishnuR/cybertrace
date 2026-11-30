"""Playbook: ransomware attack reconstruction from Windows event logs.

Rebuilds the attack chain with cybertrace.ransomware and turns it into
actions: isolate affected computers, block the attacker's address, disable
compromised and newly created accounts, and restore from backups taken before
encryption started. Leads for the officer / incident responder, not proof.
"""
from __future__ import annotations

from datetime import datetime, timezone

from ..correlation import _get, _source_of
from ..ransomware import IST, analyse
from ..reconstruct import _attrs

NAME = "ransomware"
VERSION = "1.0"
TITLE = "Ransomware attack"


def records_from_events(events: list) -> list[dict]:
    out = []
    for ev in events:
        a = _attrs(ev)
        if a.get("platform") != "windows_events" or not _get(ev, "timestamp_utc"):
            continue
        out.append({"time": datetime.fromisoformat(str(_get(ev, "timestamp_utc"))).astimezone(timezone.utc),
                    "event_id": a.get("event_id"), "family": a.get("family"), "channel": a.get("channel", ""),
                    "computer": a.get("computer", ""), "fields": a.get("fields", {}), "action": _get(ev, "action"),
                    "ref": str(_get(ev, "event_id"))})
    return out


def _short(iso: str | None) -> str:
    return datetime.fromisoformat(iso).astimezone(IST).strftime("%d %b %Y %H:%M IST") if iso else "—"


def run(events: list[dict], *, timeline: list[dict] | None = None, reference_utc: str | None = None,
        complaint: dict | None = None) -> dict:
    recs = records_from_events(events)
    r = analyse(recs) if recs else {"matched": False, "confidence": "low", "stages": [], "entry": None,
                                    "encryption": [], "ransom_notes": [], "brute_force_ips": [], "new_accounts": []}
    if not r["stages"]:
        from ..ransomware import STAGES
        r["stages"] = [{"stage": k, "label": l, "matched": False, "event_ids": [], "notes": []} for k, l in STAGES]
    source_of = {str(_get(e, "event_id")): _source_of(e) for e in events}
    files_for = lambda ids: sorted({source_of[i] for i in ids if i in source_of})
    stage = {s["stage"]: s for s in r["stages"]}
    alerts = []
    if r["matched"]:
        hosts = sorted({e["host"] for e in r["encryption"]} | ({r["entry"]["host"]} if r["entry"] else set()))
        ids = stage["mass_encryption"]["event_ids"] + stage["recovery_inhibited"]["event_ids"]
        alerts.append({"type": "isolate_hosts", "priority": "urgent", "title": f"Isolate {', '.join(hosts) or 'affected computers'}",
                       "lines": [n for n in stage["mass_encryption"]["notes"]][:3] or stage["recovery_inhibited"]["notes"][:2],
                       "action": "Disconnect these computers from the network (do not power off: memory may hold keys); "
                                 "preserve disk images and logs", "files": files_for(ids), "event_ids": ids[:12]})
        ips = sorted(set(r["brute_force_ips"]) | ({r["entry"]["ip"]} if r["entry"] and r["entry"]["ip"] else set()))
        if ips:
            ids = stage["brute_force"]["event_ids"] + stage["initial_access"]["event_ids"]
            alerts.append({"type": "block_ip", "priority": "high", "title": f"Block {', '.join(ips)}",
                           "lines": stage["brute_force"]["notes"][:1] + stage["initial_access"]["notes"][:1],
                           "action": "Block at the firewall / VPN; request subscriber details for the address",
                           "files": files_for(ids), "event_ids": ids[:12]})
        accts = sorted(set(r["new_accounts"]) | ({r["entry"]["account"]} if r["entry"] and r["entry"]["account"] else set()))
        if accts:
            ids = stage["new_admin"]["event_ids"] + stage["initial_access"]["event_ids"]
            alerts.append({"type": "disable_accounts", "priority": "high", "title": f"Disable / reset {', '.join(accts)}",
                           "lines": stage["new_admin"]["notes"][:3],
                           "action": "Disable new accounts, reset passwords of compromised ones, review admin group membership",
                           "files": files_for(ids), "event_ids": ids[:12]})
        if r["encryption"]:
            first = r["encryption"][0]
            note = r["ransom_notes"][0]["name"] if r["ransom_notes"] else None
            ids = (stage["recovery_inhibited"]["event_ids"] + stage["mass_encryption"]["event_ids"][:2]
                   + stage["ransom_note"]["event_ids"][:1])
            alerts.append({"type": "recovery", "priority": "high", "title": "Recover from backups taken before encryption",
                           "lines": [f"Encryption started {_short(first['start_utc'])}: restore from backups made before this",
                                     f"Extension {first['extension']}" + (f", note '{note}'" if note else "")
                                     + ": check No More Ransom (nomoreransom.org) for a free decryptor"]
                           + (["Shadow copies were deleted, so local restore points are gone"]
                              if stage["recovery_inhibited"]["matched"] else []),
                           "action": "Use offline / off-site backups; do not pay or contact the attackers without legal advice",
                           "files": files_for(ids), "event_ids": ids[:12]})
    enc = r["encryption"]
    return {
        "playbook": NAME, "version": VERSION, "title": TITLE,
        "matched": r["matched"], "confidence": r["confidence"],
        "stages": r["stages"],
        "summary": {
            "cards": [{"label": "Computers encrypted", "value": str(len({e["host"] for e in enc}))},
                      {"label": "Files encrypted", "value": f"{sum(e['files'] for e in enc):,}"},
                      {"label": "Encryption started", "value": _short(enc[0]["start_utc"]) if enc else "—"},
                      {"label": "Entry point", "value": (r["entry"]["ip"] or r["entry"]["account"]) if r["entry"] else "unknown"}],
            "stages_matched": f"{sum(s['matched'] for s in r['stages'])}/{len(r['stages'])}",
            "entry": r["entry"], "encryption": enc, "ransom_notes": r["ransom_notes"],
        },
        "alerts": alerts,
        "event_ids": sorted({x for s in r["stages"] for x in s["event_ids"]}),
        "note": "Chain rebuilt from Windows event logs; leads for incident response, not proof of who did it.",
    }
