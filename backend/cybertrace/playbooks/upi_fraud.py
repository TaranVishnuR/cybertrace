"""Playbook: phishing / KYC-update / UPI payment fraud.

Looks for the usual chain, and cites the events behind every step:

  1. lure            urgent bank/KYC/refund message or e-mail carrying a link or number
  2. phishing_link   the link, with brand look-alike and hidden-target checks
  3. otp_request     the sender asks for an OTP / PIN / CVV
  4. otp_shared      a different person replies with a 4-8 digit code within 15 min
  5. payee_given     the sender supplies a UPI ID to pay
  6. debit           a statement debit to one of those UPI IDs
  7. cover_up        the sender deletes messages
  8. victim_reports  someone else mentions the lost amount

Alerts: a freeze request per payee (amounts, UPI references, debit windows),
a phishing-URL takedown request, and the fraud phone number(s).

Rules are transparent keyword and entity checks, not a trained model, so an
officer can see exactly why each step matched. Output is a lead, not a finding
of guilt.
"""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any

from ..correlation import _get, _source_of
from ..reconstruct import _attrs, _text, _utc, mentions_amount

NAME = "upi_fraud"
VERSION = "1.0"
TITLE = "Phishing / KYC-update UPI fraud"

LURE_WORDS = (
    "kyc", "blocked", "block", "suspend", "suspended", "expire", "expired", "final notice", "urgent",
    "immediately", "verify", "verification", "update", "refund", "cashback", "reward", "lottery", "prize",
    "electricity", "bijli", "disconnect", "customer care", "pan card", "aadhaar", "account will be",
)
# At least one of these must appear: generic urgency ("update", "immediately")
# alone is common in ordinary chats.
STRONG_LURE_WORDS = frozenset({
    "kyc", "blocked", "block", "suspend", "suspended", "expired", "refund", "cashback", "reward", "lottery",
    "prize", "electricity", "bijli", "disconnect", "pan card", "aadhaar", "account will be", "final notice",
    "customer care",
})
OTP_RE = re.compile(r"\b(otp|one[\s-]?time[\s-]?password|upi pin|\bpin\b|cvv|verification code|code received)\b",
                    re.IGNORECASE)
CODE_RE = re.compile(r"(?<!\d)\d{4,8}(?!\d)")
OTP_REPLY_MINUTES = 15

BRANDS = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "axis": {"axisbank.com"},
    "kotak": {"kotak.com"},
    "pnb": {"pnbindia.in"},
    "baroda": {"bankofbaroda.in"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "npci": {"npci.org.in"},
}
# Common UPI handles -> app and bank, to tell the officer whom to send a freeze request.
PSP = {
    "ybl": "PhonePe (Yes Bank)", "ibl": "PhonePe (ICICI Bank)", "axl": "PhonePe (Axis Bank)",
    "okaxis": "Google Pay (Axis Bank)", "okhdfcbank": "Google Pay (HDFC Bank)",
    "okicici": "Google Pay (ICICI Bank)", "oksbi": "Google Pay (SBI)",
    "paytm": "Paytm", "ptyes": "Paytm (Yes Bank)", "ptaxis": "Paytm (Axis Bank)",
    "pthdfc": "Paytm (HDFC Bank)", "ptsbi": "Paytm (SBI)",
    "apl": "Amazon Pay", "yapl": "Amazon Pay (Yes Bank)", "rapl": "Amazon Pay (RBL Bank)",
    "upi": "BHIM", "axisbank": "Axis Bank", "icici": "ICICI Bank", "hdfcbank": "HDFC Bank", "sbi": "SBI",
}


# ------------------------------------------------------------------ helpers
def _registrable(host: str) -> str:
    parts = host.lower().split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "gov", "ac", "org", "net", "nic", "bank") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def lookalike_brand(host: str) -> str | None:
    """Brand a host imitates, if it uses the brand's name but isn't the brand's domain."""
    host = (host or "").lower()
    reg = _registrable(host)
    if host.endswith(".bank.in"):
        return None  # RBI-reserved domain for regulated banks
    for brand, official in BRANDS.items():
        if re.search(rf"(^|[.\-]){brand}", host) and reg not in official:
            return brand
    return None


def _host(url: str) -> str:
    m = re.match(r"^[a-z]+://([^/:?#]+)", url or "", re.IGNORECASE)
    return (m.group(1) if m else "").lower()


def _ents(ev: Any, etype: str, field: str | None = None) -> list[str]:
    return [str(_get(e, "value")) for e in (_get(ev, "entities") or [])
            if _get(e, "type") == etype and (field is None or (_get(e, "field") or "text") == field)]


def _eid(ev: Any) -> str:
    return str(_get(ev, "event_id"))


def mask_code(text: str) -> str:
    """Hide all but the first two digits of OTP-like codes for display."""
    return CODE_RE.sub(lambda m: m.group(0)[:2] + "•" * (len(m.group(0)) - 2), text)


def _prose(ev: Any) -> str:
    """Message text with URLs, UPI IDs, e-mails etc. blanked out, so words inside
    them ("kyc.verify@ybl", ".../update?id=") don't count as urgency words."""
    text = list(_text(ev))
    for e in _get(ev, "entities") or []:
        if (_get(e, "field") or "text") == "text" and _get(e, "start") is not None:
            for i in range(_get(e, "start"), min(_get(e, "end"), len(text))):
                text[i] = " "
    return "".join(text).lower()


def _stage(key: str, label: str) -> dict:
    return {"stage": key, "label": label, "matched": False, "event_ids": [], "notes": []}


# --------------------------------------------------------------------- run
def run(events: list[dict], *, timeline: list[dict] | None = None,
        reference_utc: str | None = None, complaint: dict | None = None) -> dict:
    by_id = {_eid(e): e for e in events}
    rows = {r["event_id"]: r for r in (timeline or [])}
    stages = {k: _stage(k, l) for k, l in (
        ("lure", "Lure message or e-mail"),
        ("phishing_link", "Phishing link"),
        ("otp_request", "OTP / PIN requested"),
        ("otp_shared", "Code shared by the victim"),
        ("payee_given", "UPI ID supplied by the sender"),
        ("debit", "Money debited to that UPI ID"),
        ("cover_up", "Sender deleted messages"),
        ("victim_reports", "Loss reported by the victim or others"),
    )}

    # 1. lure
    lure_events, fraud_actors, fraud_phones = [], set(), set()
    for ev in events:
        if _get(ev, "action") not in ("message", "email_received"):
            continue
        text = _prose(ev)
        words = sorted({w for w in LURE_WORDS if re.search(rf"\b{re.escape(w)}\b", text)})
        has_hook = bool(_ents(ev, "url", "text") or _ents(ev, "url") or _ents(ev, "phone", "text"))
        a = _attrs(ev)
        email_flags = []
        if _get(ev, "action") == "email_received":
            auth = a.get("authentication") or {}
            email_flags += [f"{k.upper()} {v}" for k, v in auth.items() if v in ("fail", "softfail")]
            if a.get("reply_to_differs"):
                email_flags.append("Reply-To differs from sender")
            if any(l.get("text_shows_different_domain") for l in a.get("links", [])):
                email_flags.append("link text shows a different site than the real target")
            brand = lookalike_brand(a.get("from_domain") or "")
            if brand:
                email_flags.append(f"sender domain {a.get('from_domain')} imitates {brand.upper()}")
        strong = any(w in STRONG_LURE_WORDS for w in words)
        if (len(words) >= 2 and strong and has_hook) or (email_flags and has_hook and words):
            lure_events.append(ev)
            actor = _get(ev, "actor")
            if actor:
                fraud_actors.add(actor)
            fraud_phones.update(_ents(ev, "phone"))
            stages["lure"]["event_ids"].append(_eid(ev))
            stages["lure"]["notes"].append(
                f"{_source_of(ev)}: urgency words {', '.join(repr(w) for w in words[:5])}"
                + (f"; {'; '.join(email_flags)}" if email_flags else ""))
    stages["lure"]["matched"] = bool(lure_events)
    # The fraudster's number written as the sender of chat messages also marks them as fraud actor.
    for ev in events:
        if set(_ents(ev, "phone", "actor")) & fraud_phones and _get(ev, "actor"):
            fraud_actors.add(_get(ev, "actor"))

    def is_fraud(ev: Any) -> bool:
        return _get(ev, "actor") in fraud_actors

    # 2. phishing links
    urls = defaultdict(set)
    for ev in lure_events:
        for u in _ents(ev, "url"):
            urls[u].add(_eid(ev))
    link_alerts = []
    for u, eids in sorted(urls.items()):
        host = _host(u)
        brand = lookalike_brand(host)
        files = sorted({_source_of(e) for e in events if u in _ents(e, "url")})
        stages["phishing_link"]["event_ids"] += sorted(eids)
        stages["phishing_link"]["notes"].append(
            f"{u} appears in {len(files)} file(s)" + (f"; domain imitates {brand.upper()}" if brand else ""))
        link_alerts.append({"type": "phishing_url", "priority": "high" if brand else "medium", "url": u,
                            "host": host, "imitates": brand.upper() if brand else None, "files": files,
                            "action": "Request takedown / blocking of this domain",
                            "event_ids": sorted({_eid(e) for e in events if u in _ents(e, "url")})})
    stages["phishing_link"]["matched"] = bool(urls)

    # 3-4. OTP request and reply
    msgs_by_source = defaultdict(list)
    for ev in events:
        if _get(ev, "action") == "message" and _utc(ev):
            msgs_by_source[_source_of(ev)].append(ev)
    for evs in msgs_by_source.values():
        evs.sort(key=_utc)
        for i, ev in enumerate(evs):
            if is_fraud(ev) and (m := OTP_RE.search(_prose(ev))):
                stages["otp_request"]["event_ids"].append(_eid(ev))
                stages["otp_request"]["notes"].append(f"{_source_of(ev)}: asks for '{m.group(0)}'")
                for nxt in evs[i + 1:]:
                    if (_utc(nxt) - _utc(ev)).total_seconds() > OTP_REPLY_MINUTES * 60:
                        break
                    t = _text(nxt).strip()
                    if not is_fraud(nxt) and CODE_RE.search(t) and len(t) <= 40:
                        stages["otp_shared"]["event_ids"].append(_eid(nxt))
                        stages["otp_shared"]["notes"].append(
                            f"'{mask_code(t)}' sent {int((_utc(nxt) - _utc(ev)).total_seconds() // 60)} min "
                            f"after the request (code masked)")
                        break
    for k in ("otp_request", "otp_shared"):
        stages[k]["matched"] = bool(stages[k]["event_ids"])

    # 5. payees given by the fraud actor
    payees: dict[str, list[str]] = defaultdict(list)
    for ev in events:
        if is_fraud(ev) and _get(ev, "action") == "message":
            for v in _ents(ev, "upi"):
                payees[v].append(_eid(ev))
    for v, eids in payees.items():
        stages["payee_given"]["event_ids"] += eids
        stages["payee_given"]["notes"].append(f"{v}: {PSP.get(v.rpartition('@')[2], 'unknown app/bank')}")
    stages["payee_given"]["matched"] = bool(payees)

    # 6. debits to those payees
    debits = []
    for ev in events:
        if _get(ev, "action") != "debit":
            continue
        vpas = set(_ents(ev, "upi")) | ({_attrs(ev).get("counterparty_vpa")} - {None})
        hit = sorted(vpas & set(payees))
        if not hit:
            continue
        a = _attrs(ev)
        row = rows.get(_eid(ev), {})
        debits.append({"event_id": _eid(ev), "payee": hit[0], "amount": a.get("amount"),
                       "upi_ref": a.get("upi_ref"), "source": _source_of(ev),
                       "when": row.get("timestamp_display") or _get(ev, "timestamp_original"),
                       "window_start_utc": row.get("window_start_utc") or _get(ev, "timestamp_utc"),
                       "window_end_utc": row.get("window_end_utc") or _get(ev, "timestamp_utc")})
        stages["debit"]["event_ids"].append(_eid(ev))
        stages["debit"]["notes"].append(f"Rs {Decimal(a.get('amount') or 0):,.2f} to {hit[0]} "
                                        f"({_source_of(ev)}, UPI ref {a.get('upi_ref') or 'n/a'})")
    stages["debit"]["matched"] = bool(debits)

    # 7. cover-up
    for ev in events:
        if is_fraud(ev) and _get(ev, "action") == "message_deleted":
            stages["cover_up"]["event_ids"].append(_eid(ev))
            stages["cover_up"]["notes"].append(f"{_source_of(ev)}: message deleted by {_get(ev, 'actor')}")
    stages["cover_up"]["matched"] = bool(stages["cover_up"]["event_ids"])

    # 8. victim or others mention the amounts
    for d in debits:
        amt = Decimal(d["amount"])
        for ev in events:
            if _get(ev, "action") == "message" and not is_fraud(ev) and mentions_amount(_text(ev), amt):
                st = stages["victim_reports"]
                if _eid(ev) not in st["event_ids"]:
                    st["event_ids"].append(_eid(ev))
                note = f"{_source_of(ev)}: {_get(ev, 'actor')} mentions Rs {amt:,.2f}"
                if note not in st["notes"]:
                    st["notes"].append(note)
    stages["victim_reports"]["matched"] = bool(stages["victim_reports"]["event_ids"])

    # verdict
    core = sum(stages[k]["matched"] for k in ("lure", "payee_given", "debit"))
    support = sum(stages[k]["matched"] for k in ("phishing_link", "otp_request", "otp_shared", "cover_up"))
    confidence = "high" if core == 3 else "medium" if core == 2 or (core == 1 and support >= 2) else "low"
    matched = core >= 2 or (core == 1 and support >= 2)

    # alerts
    alerts = []
    ref_time = datetime.fromisoformat(reference_utc).astimezone(timezone.utc) if reference_utc else None
    by_payee = defaultdict(list)
    for d in debits:
        by_payee[d["payee"]].append(d)
    for payee, ds in sorted(by_payee.items(), key=lambda x: -sum(Decimal(d["amount"]) for d in x[1])):
        total = sum(Decimal(d["amount"]) for d in ds)
        latest_end = max(datetime.fromisoformat(d["window_end_utc"]) for d in ds)
        hours = round((ref_time - latest_end).total_seconds() / 3600, 1) if ref_time else None
        alerts.append({
            "type": "freeze_request", "priority": "urgent", "payee": payee,
            "payee_app_bank": PSP.get(payee.rpartition("@")[2], "unknown"),
            "total_amount": f"{total:.2f}", "debits": len(ds),
            "upi_refs": [d["upi_ref"] for d in ds if d["upi_ref"]],
            "when": [d["when"] for d in ds], "hours_before_complaint": hours,
            "action": "Send a lien/freeze request for this UPI ID and the UPI references to the payee's bank",
            "event_ids": [d["event_id"] for d in ds] + payees.get(payee, []),
        })
    alerts += link_alerts
    for ph in sorted(fraud_phones):
        files = sorted({_source_of(e) for e in events if ph in _ents(e, "phone")})
        alerts.append({"type": "fraud_number", "priority": "high", "phone": ph, "files": files,
                       "action": "Request subscriber details and report the number for blocking",
                       "event_ids": sorted(_eid(e) for e in events if ph in _ents(e, "phone"))})

    total_loss = sum((Decimal(d["amount"]) for d in debits), Decimal("0"))
    lure_times = sorted(_utc(by_id[e]) for e in stages["lure"]["event_ids"] if _utc(by_id[e]))
    return {
        "playbook": NAME, "version": VERSION, "title": TITLE,
        "matched": matched, "confidence": confidence,
        "stages": list(stages.values()),
        "summary": {
            "total_loss": f"{total_loss:.2f}", "debits": len(debits), "payees": sorted(payees),
            "fraud_actors": sorted(fraud_actors), "fraud_phones": sorted(fraud_phones),
            "phishing_urls": sorted(urls),
            "first_lure_utc": lure_times[0].isoformat() if lure_times else None,
            "stages_matched": f"{sum(s['matched'] for s in stages.values())}/{len(stages)}",
        },
        "debits": debits,
        "alerts": alerts,
        "event_ids": sorted({e for s in stages.values() for e in s["event_ids"]}),
        "note": "Rule-based lead for investigation; every step cites its evidence. Not a finding of guilt.",
    }
