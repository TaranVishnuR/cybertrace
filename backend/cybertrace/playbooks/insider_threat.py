"""Playbook: insider threat (data theft, sabotage) from organisational logs.

Runs cybertrace.insider on the case's CERT-format log events and reports the
flagged users, the scenario patterns found and every reason with its source
rows. Leads for the investigating officer, not findings of guilt.
"""
from __future__ import annotations

from datetime import date

from ..correlation import _get, _source_of
from ..insider import FLAG_SCORE, Activity, analyse
from ..cert_format import parse_date
from ..reconstruct import _attrs

NAME = "insider_threat"
VERSION = "1.0"
TITLE = "Insider threat (data theft / sabotage)"

KIND_FROM_ACTION = {"logon": "logon", "logoff": "logoff", "usb_connect": "usb_connect",
                    "usb_disconnect": "usb_disconnect", "file_copy": "file", "email_sent": "email", "web_visit": "http"}
STAGES = [
    ("new_after_hours", "Unusual after-hours logons"),
    ("removable_media", "New or unusually heavy USB / file copying"),
    ("leak_site", "Leak or paste site visited"),
    ("job_search", "Job hunting"),
    ("keylogger", "Keylogger downloaded"),
    ("other_pc", "Logged on to someone else's dedicated PC"),
    ("mass_email", "Mass e-mail"),
    ("departure", "Left the organisation soon after"),
]
STAGE_OF = {"new_usb": "removable_media", "usb_spike": "removable_media", "file_spike": "removable_media"}


def _activities(events: list) -> list[Activity]:
    out = []
    for ev in events:
        a = _attrs(ev)
        kind = a.get("cert_kind") or KIND_FROM_ACTION.get(_get(ev, "action")) if a.get("platform") == "cert_logs" else None
        if not kind:
            continue
        try:
            ts = parse_date(str(_get(ev, "timestamp_original")))
        except ValueError:
            continue
        out.append(Activity(str(_get(ev, "actor")), ts, kind, a.get("pc", ""), a.get("fields", {}),
                            str(_get(ev, "event_id"))))
    return out


def run(events: list[dict], *, timeline: list[dict] | None = None, reference_utc: str | None = None,
        complaint: dict | None = None) -> dict:
    acts = _activities(events)
    logs_end = None
    raw_end = (complaint or {}).get("logs_end_date")
    if raw_end:
        try:
            logs_end = date.fromisoformat(str(raw_end)[:10])
        except ValueError:
            logs_end = None
    results = analyse(acts, keep_refs=True, logs_end=logs_end) if acts else []
    source_of = {str(_get(e, "event_id")): _source_of(e) for e in events}
    flagged = [r for r in results if r["flagged"]]
    top = flagged[0] if flagged else (results[0] if results else None)

    stages = []
    for key, label in STAGES:
        st = {"stage": key, "label": label, "matched": False, "event_ids": [], "notes": []}
        if top:
            if key == "departure":
                st["matched"] = top["departed"]
                if top["departed"]:
                    st["notes"].append(f"no activity after {top['last_active']}")
            for ind in top["indicators"]:
                if STAGE_OF.get(ind["indicator"], ind["indicator"]) == key:
                    st["matched"] = True
                    st["notes"].append(f"{ind['day']}: {ind['reason']}")
                    st["event_ids"] += [r for r in ind["refs"] if r not in st["event_ids"]]
        st["notes"] = st["notes"][:6]
        stages.append(st)

    alerts = []
    for r in flagged:
        refs = [x for i in r["indicators"] for x in i["refs"]]
        alerts.append({
            "type": "insider_user", "priority": "urgent" if r["patterns"] else "high",
            "title": f"Review user {r['user']} (score {r['score']:g})",
            "lines": [p["label"] for p in r["patterns"]] + [f"{i['day']}: {i['reason']}" for i in r["indicators"][:4]]
            + ([f"Left the organisation after {r['last_active']}"] if r["departed"] else []),
            "action": "Preserve this user's mailbox, devices and logs; review the cited activity; "
                      "consider suspending access pending review",
            "files": sorted({source_of[x] for x in refs if x in source_of}),
            "event_ids": refs[:20],
        })
    confidence = ("high" if flagged and flagged[0]["patterns"] else
                  "medium" if flagged else "low")
    return {
        "playbook": NAME, "version": VERSION, "title": TITLE,
        "matched": bool(flagged), "confidence": confidence,
        "stages": stages,
        "summary": {
            "cards": [{"label": "Users flagged", "value": str(len(flagged))},
                      {"label": "Highest score", "value": f"{top['score']:g}" if top else "—"},
                      {"label": "Scenario patterns", "value": ", ".join(p["pattern"] for p in top["patterns"])
                       if top and top["patterns"] else "none"},
                      {"label": "Users analysed", "value": str(len({a.user for a in acts}))}],
            "flagged_users": [r["user"] for r in flagged],
            "stages_matched": f"{sum(s['matched'] for s in stages)}/{len(stages)}",
            "threshold": FLAG_SCORE,
            "logs_end_date": logs_end.isoformat() if logs_end else None,
        },
        "users": [{k: r[k] for k in ("user", "score", "flagged", "patterns", "departed", "last_active", "flagged_days")}
                  for r in results[:10]],
        "alerts": alerts,
        "event_ids": sorted({x for s in stages for x in s["event_ids"]}),
        "note": "Behaviour compared with each user's own history; leads for investigation, not findings of guilt.",
    }
