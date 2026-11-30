"""Cyberbullying / harassment analysis over chat messages.

Message classification (cybertrace.abuse) says WHAT a message is; this module
asks whether a PATTERN of harassment exists, which is what separates bullying
from an argument or banter between friends:

  one-sided         the abuse goes from the sender to the victim, not both ways
  persistent        abuse on several different days
  escalating        later abusive messages are more severe than earlier ones
  ignored a stop    abuse continues after the victim asked for it to stop
  severe            any threat, sexual / image-based abuse or self-harm encouragement
  pile-on           several people abusing the same victim
  exposure          the victim's phone number or address shared by an abuser

The victim is the complainant (matched by name to a chat participant; in
screenshots, the phone's owner). If the name doesn't match anyone, the person
who asked others to stop, or else the least abusive participant, is used.

A sender is flagged as an offender when the abuse is severe, OR continued after
a stop request, OR is repeated (5+ abusive messages on 2+ days) — unless it is
mutual (the victim abused them back at least half as often) and nothing severe
happened, which looks like a quarrel or banter rather than bullying.
"""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timezone
from statistics import mean
from zoneinfo import ZoneInfo

from .abuse import classify, keyword_hit

SEVERE = ("threat", "sexual", "self_harm")
REPEAT_MESSAGES, REPEAT_DAYS, PERSISTENT_DAYS = 5, 2, 3
ADDRESS_RE = re.compile(r"\b(address|lives\s+(at|in)|ghar\s+ka\s+pata|house\s+no|flat\s+no|room\s+no)\b", re.IGNORECASE)
IST = ZoneInfo("Asia/Kolkata")


def _same_person(name: str | None, hint: str | None) -> bool:
    if not name or not hint:
        return False
    n, h = name.lower().strip(), hint.lower().strip()
    first = h.split()[0] if h.split() else h
    return n == h or (len(first) >= 3 and first in n.split())


def analyse(messages: list[dict], *, victim_name: str | None = None, victim_phone: str | None = None) -> dict:
    """messages: {id, time (aware), sender, text, source, phones: [normalised phone numbers in the text]}."""
    msgs = sorted(messages, key=lambda m: (m["time"], m["id"]))
    for m in msgs:
        m["verdict"] = classify(m["text"])
    senders = sorted({m["sender"] for m in msgs if m["sender"]})

    owner_aliases = {s for s in senders if s.startswith("Phone owner")}
    victim = {s for s in senders if _same_person(s, victim_name)} | owner_aliases
    if not victim:
        stops = defaultdict(int)
        for m in msgs:
            if m["verdict"].stop_request:
                stops[m["sender"]] += 1
        if stops:
            victim = {max(stops, key=stops.get)}
        elif senders:
            abuse = {s: sum(m["verdict"].abusive for m in msgs if m["sender"] == s) for s in senders}
            victim = {min(abuse, key=lambda s: (abuse[s], s))}
    named = sorted(v for v in victim if v not in owner_aliases)
    if named:
        victim_label = " / ".join(named)
    elif victim and victim_name:
        victim_label = f"{victim_name} (phone owner)"
    else:
        victim_label = " / ".join(sorted(victim)) or "unknown"

    first_stop = next((m for m in msgs if m["sender"] in victim and m["verdict"].stop_request), None)
    victim_abuse_by_source = defaultdict(int)
    for m in msgs:
        if m["sender"] in victim and m["verdict"].abusive:
            victim_abuse_by_source[m["source"]] += 1

    offenders = []
    for s in senders:
        if s in victim:
            continue
        mine = [m for m in msgs if m["sender"] == s]
        abusive = [m for m in mine if m["verdict"].abusive]
        if not abusive:
            continue
        cats, cat_ids = defaultdict(int), defaultdict(list)
        for m in abusive:
            for c in m["verdict"].categories:
                cats[c] += 1
                cat_ids[c].append(m["id"])
        days = sorted({m["time"].astimezone(IST).date() for m in abusive})
        after_stop = [m for m in abusive if first_stop and m["time"] > first_stop["time"]]
        sev = [m["verdict"].severity for m in abusive]
        third = max(1, len(sev) // 3)
        escalating = len(sev) >= 4 and mean(sev[-third:]) > mean(sev[:third])
        their_sources = {m["source"] for m in mine}
        victim_back = sum(victim_abuse_by_source[src] for src in their_sources)
        severe = [c for c in SEVERE if cats.get(c)]
        mutual = victim_back >= 0.5 * len(abusive) and not severe
        exposure = [m for m in mine if (victim_phone and victim_phone in m.get("phones", []))
                    or (ADDRESS_RE.search(m["text"]) and re.search(r"\d", m["text"]))]
        repeated = len(abusive) >= REPEAT_MESSAGES and len(days) >= REPEAT_DAYS
        flagged = bool(severe or after_stop or repeated) and not (mutual and not after_stop)
        score = sum(sev) + 5 * len(severe) + 3 * min(len(after_stop), 3) + len(days) + 2 * bool(exposure)
        offenders.append({
            "sender": s, "flagged": flagged, "score": round(score, 1), "abusive_messages": len(abusive),
            "messages": len(mine), "categories": dict(cats), "days": [d.isoformat() for d in days],
            "first": abusive[0]["time"].isoformat(), "last": abusive[-1]["time"].isoformat(),
            "after_stop": len(after_stop), "escalating": escalating, "mutual": mutual, "severe": severe,
            "victim_replied_abusively": victim_back, "exposure": len(exposure),
            "phones": sorted({p for m in mine for p in m.get("sender_phones", [])}),
            "sources": sorted(their_sources),
            "message_ids": [m["id"] for m in abusive], "category_ids": dict(cat_ids), "after_stop_ids": [m["id"] for m in after_stop],
            "exposure_ids": [m["id"] for m in exposure],
            "examples": [{"id": m["id"], "time": m["time"].isoformat(), "text": m["text"][:160],
                          "categories": sorted(m["verdict"].categories)} for m in
                         sorted(abusive, key=lambda m: -m["verdict"].severity)[:5]],
        })
    offenders.sort(key=lambda o: (-o["flagged"], -o["score"], o["sender"]))
    return {"victim": victim_label, "victim_aliases": sorted(victim),
            "first_stop": {"id": first_stop["id"], "time": first_stop["time"].isoformat(), "text": first_stop["text"][:120]}
            if first_stop else None,
            "offenders": offenders,
            "message_verdicts": {m["id"]: m["verdict"].to_dict() for m in msgs}}


def keyword_baseline(messages: list[dict]) -> bool:
    """Naive alarm: any message containing any listed abusive word or phrase."""
    return any(keyword_hit(m["text"]) for m in messages)
