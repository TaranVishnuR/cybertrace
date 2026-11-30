"""Playbook: cyberbullying / online harassment in chats (WhatsApp exports, screenshots).

Uses cybertrace.bullying to decide whether there is a pattern of harassment,
who is behind it, and how serious it is. Actions focus on preserving evidence,
the platform report, identifying the account holder and, where messages
encourage self-harm, the victim's safety. Leads for the officer, not proof.
"""
from __future__ import annotations

from datetime import datetime, timezone

from ..bullying import IST, analyse
from ..correlation import _get, _source_of
from ..reconstruct import _attrs, _text

NAME = "cyberbullying"
VERSION = "1.0"
TITLE = "Cyberbullying / online harassment"
CHAT_PLATFORMS = {"whatsapp", "chat_screenshot"}
LABELS = {"insult": "insults", "threat": "threats", "sexual": "sexual / image-based abuse",
          "self_harm": "self-harm encouragement", "exclusion": "exclusion / humiliation"}


def messages_from_events(events: list) -> list[dict]:
    out = []
    for ev in events:
        a = _attrs(ev)
        if a.get("platform") not in CHAT_PLATFORMS or _get(ev, "action") != "message" or not _get(ev, "timestamp_utc"):
            continue
        ents = _get(ev, "entities") or []
        out.append({"id": str(_get(ev, "event_id")), "sender": _get(ev, "actor") or "",
                    "time": datetime.fromisoformat(str(_get(ev, "timestamp_utc"))).astimezone(timezone.utc),
                    "text": _text(ev), "source": _source_of(ev),
                    "phones": [e["value"] for e in ents if e.get("type") == "phone" and e.get("field") == "text"],
                    "sender_phones": [e["value"] for e in ents if e.get("type") == "phone" and e.get("field") == "actor"]})
    return out


def _when(iso: str) -> str:
    return datetime.fromisoformat(iso).astimezone(IST).strftime("%d %b %Y")


def run(events: list[dict], *, timeline: list[dict] | None = None, reference_utc: str | None = None,
        complaint: dict | None = None) -> dict:
    complaint = complaint or {}
    msgs = messages_from_events(events)
    phone = None
    if complaint.get("complainant_phone"):
        from ..entities import normalize_phone
        phone = normalize_phone(str(complaint["complainant_phone"]))
    r = analyse(msgs, victim_name=complaint.get("complainant_name"), victim_phone=phone) if msgs else \
        {"victim": None, "offenders": [], "first_stop": None, "message_verdicts": {}}
    flagged = [o for o in r["offenders"] if o["flagged"]]
    source_of = {m["id"]: m["source"] for m in msgs}

    def stage(key, label, offs, ids_key, note_fn):
        hits = [o for o in offs if note_fn(o)]
        return {"stage": key, "label": label, "matched": bool(hits),
                "event_ids": [i for o in hits for i in o[ids_key]][:20],
                "notes": [note_fn(o) for o in hits][:6]}

    cat_ids = lambda o, c: [e["id"] for e in o["examples"] if c in e["categories"]] or o["message_ids"][:3]
    stages = [
        stage("abusive_messages", "Abusive messages aimed at the victim", flagged, "message_ids",
              lambda o: f"{o['sender']}: {o['abusive_messages']} abusive of {o['messages']} messages "
                        f"({', '.join(LABELS[c] for c in sorted(o['categories']))})"),
    ]
    for key, cat, label in (("threats", "threat", "Threats of violence"),
                            ("sexual_harassment", "sexual", "Sexual harassment / threat to leak images"),
                            ("self_harm_encouragement", "self_harm", "Encouraging self-harm")):
        hits = [o for o in flagged if o["categories"].get(cat)]
        stages.append({"stage": key, "label": label, "matched": bool(hits),
                       "event_ids": [i for o in hits for i in cat_ids(o, cat)][:20],
                       "notes": [f"{o['sender']}: {o['categories'][cat]} message(s)" for o in hits]})
    stages += [
        stage("ignored_stop_request", "Continued after the victim asked to stop", flagged, "after_stop_ids",
              lambda o: o["after_stop"] and f"{o['sender']}: {o['after_stop']} abusive message(s) after "
                                            f"\"{(r['first_stop'] or {}).get('text', '')[:60]}\""),
        stage("persistent", "Repeated over several days", flagged, "message_ids",
              lambda o: len(o["days"]) >= 3 and f"{o['sender']}: abuse on {len(o['days'])} days, "
                                                f"{_when(o['first'])} to {_when(o['last'])}"),
        stage("escalating", "Getting more severe over time", flagged, "message_ids",
              lambda o: o["escalating"] and f"{o['sender']}: later messages more severe than earlier ones"),
        {"stage": "pile_on", "label": "Several people targeting the victim", "matched": len(flagged) >= 2,
         "event_ids": [i for o in flagged for i in o["message_ids"][:2]] if len(flagged) >= 2 else [],
         "notes": [f"{len(flagged)} people: {', '.join(o['sender'] for o in flagged)}"] if len(flagged) >= 2 else []},
        stage("personal_details_exposed", "Victim's phone number / address shared", flagged, "exposure_ids",
              lambda o: o["exposure"] and f"{o['sender']}: {o['exposure']} message(s) sharing personal details"),
    ]

    alerts = []
    for o in flagged:
        ids = o["message_ids"][:20]
        alerts.append({
            "type": "offender", "priority": "urgent" if o["severe"] else "high",
            "title": f"Harassment by {o['sender']}" + (f" ({', '.join(o['phones'])})"
                                                       if o["phones"] and not any(ch.isdigit() for ch in o["sender"]) else ""),
            "lines": [f"{o['abusive_messages']} abusive messages on {len(o['days'])} day(s), "
                      f"{_when(o['first'])} to {_when(o['last'])}",
                      ", ".join(f"{n} {LABELS[c]}" for c, n in sorted(o["categories"].items()))]
                     + ([f"Continued {o['after_stop']} time(s) after the victim asked to stop"] if o["after_stop"] else [])
                     + ([f"Worst: \"{o['examples'][0]['text'][:100]}\""] if o["examples"] else []),
            "action": "Preserve full chat exports (with media) and screenshots; report and block the account on the "
                      "platform; request subscriber details for the number / account"
                      + ("; threats or sexual image abuse may warrant an FIR" if o["severe"] else ""),
            "files": sorted({source_of[i] for i in ids if i in source_of}), "event_ids": ids,
        })
    if any(o["categories"].get("self_harm") for o in flagged):
        ids = [i for o in flagged for i in cat_ids(o, "self_harm")]
        alerts.insert(0, {"type": "safety", "priority": "urgent", "title": "Check on the victim's safety",
                          "lines": ["Messages encourage the victim to harm themselves",
                                    "Tele-MANAS (national mental-health helpline): 14416"],
                          "action": "Contact the victim / guardian promptly and offer counselling support",
                          "files": sorted({source_of[i] for i in ids if i in source_of}), "event_ids": ids[:10]})
    if flagged:
        alerts.append({"type": "note", "priority": "medium", "title": "If the victim is under 18",
                       "lines": ["Involve parents or guardians and follow child-protection procedures"
                                 + ("; sexual content involving a child falls under POCSO"
                                    if any(o["categories"].get("sexual") for o in flagged) else "")],
                       "action": "Handle with child-protection safeguards", "files": [], "event_ids": []})

    worst = max((c for o in flagged for c in o["categories"]),
                key=lambda c: ("insult", "exclusion", "sexual", "threat", "self_harm").index(c), default=None)
    confidence = ("high" if any(o["severe"] or o["after_stop"] for o in flagged) else "medium" if flagged else "low")
    return {
        "playbook": NAME, "version": VERSION, "title": TITLE,
        "matched": bool(flagged), "confidence": confidence, "stages": stages,
        "summary": {
            "cards": [{"label": "Victim", "value": r["victim"] or "—"},
                      {"label": "People harassing", "value": str(len(flagged))},
                      {"label": "Abusive messages", "value": str(sum(o["abusive_messages"] for o in flagged))},
                      {"label": "Most serious", "value": LABELS.get(worst, "—")}],
            "stages_matched": f"{sum(s['matched'] for s in stages)}/{len(stages)}",
            "victim": r["victim"], "offenders": [o["sender"] for o in flagged],
            "not_flagged": [{"sender": o["sender"], "abusive_messages": o["abusive_messages"], "mutual": o["mutual"]}
                            for o in r["offenders"] if not o["flagged"]],
        },
        "offenders": r["offenders"],
        "message_verdicts": r["message_verdicts"],
        "alerts": alerts,
        "event_ids": sorted({i for s in stages for i in s["event_ids"]}
                            | ({r["first_stop"]["id"]} if r.get("first_stop") and flagged else set())),
        "note": "Pattern of messages, judged against who sent them, when and how often; leads, not findings of guilt.",
    }
