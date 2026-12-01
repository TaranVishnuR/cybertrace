"""Insider-threat analysis over organisational activity logs (CERT r4.2 format).

The same code serves two purposes:
  * the insider_threat playbook, on the events of one case (an organisation's
    log export for a complaint), with evidence references kept;
  * scripts/evaluate_cert.py, streaming the full CERT dataset (millions of
    rows) and scoring users against CERT's answer key, without references.

Method (transparent, per user, against the user's OWN history):
  1. Aggregate activity into user-days: logons (after-hours ones separately),
     USB connects, file copies, e-mails (external, with attachments, mass),
     web visits to leak sites / job sites / keylogger downloads, and logons
     to someone else's dedicated PC.
  2. Indicators: a day is unusual when it shows behaviour that user rarely or
     never showed before (e.g. first after-hours work in 30+ active days, a
     USB burst three times the user's normal), or behaviour that is risky in
     itself (a leak site, a keylogger download).
  3. Patterns that match known insider scenarios, within a time window:
       P1 after-hours + new USB use + leak-site upload
       P2 job hunting, then a USB / file-copy burst
       P3 keylogger download, then use of another person's machine or a mass e-mail
  4. Departure: the user's activity stops well before the data ends (or before
     the organisation's export ends, when a case holds one person's logs and the
     complaint gives logs_end_date). Risky behaviour shortly before leaving
     scores higher.
Users are ranked by score; every point of score cites the day and reason.

Two detector versions (analyse(version=...)):
  v1  the original rules above, evaluated untuned on CERT r4.2 (the official result).
  v2  written AFTER the r4.2 evaluation showed that 477 of 494 false alarms
      rested on job-site visits alone, piled up day after day:
        * each indicator kind adds its weight at most once per 30 days, so a
          habit (browsing job sites all year) no longer outscores an incident;
        * a user is flagged only with an ACTION indicator (data leaving or
          sabotage: new / unusual USB use, a file-copy burst, a leak site, a
          keylogger, a first mass e-mail, unusual external e-mail with
          attachments); job hunting, after-hours work and other people's PCs
          are context that raises the score but cannot flag on their own;
        * pattern P4 (from the r5.2 readme's scenario 4): logging on to another
          person's PC, then unusual external e-mail with attachments.
      Because v2 was shaped by r4.2's results, its r4.2 numbers are in-sample;
      the honest test is a release it was not designed on (r5.2).

Thresholds are fixed constants below, chosen from the scenario descriptions,
not fitted to the answer key.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Iterable

WORK_START, WORK_END = 7, 19          # work hours [07:00, 19:00) on weekdays
MIN_HISTORY_DAYS = 15                 # active days needed before "new behaviour" can be judged
RARE_FRACTION = 0.05                  # "rarely": on fewer than 5% of previous active days
SPIKE_FACTOR = 3.0
MASS_EMAIL_RECIPIENTS = 15
PATTERN_WINDOW_DAYS = 14
JOB_TO_THEFT_DAYS = 60
DEPARTURE_GAP_DAYS = 14
FLAG_SCORE = 6.0
V2_REPEAT_WINDOW_DAYS = 30            # v2: an indicator kind counts once per 30 days
ACTION_INDICATORS = {"new_usb", "usb_spike", "file_spike", "leak_site", "keylogger", "mass_email", "ext_email_attach"}
V2_ONLY_INDICATORS = {"ext_email_attach"}

LEAK_RE = re.compile(r"wikileaks|pastebin|anonfiles|dropleak", re.IGNORECASE)
JOB_RE = re.compile(r"careerbuilder|monster\.com|indeed|simplyhired|jobhuntersbible|linkedin\.com/jobs|"
                    r"job-?hunt|hotjobs|craigslist\.org/.*job|glassdoor|naukri|\bjobs?\.|/careers?\b|resume",
                    re.IGNORECASE)
KEYLOG_RE = re.compile(r"keylog", re.IGNORECASE)

# per user-day counters
F = ["logons", "after_hours_logons", "usb", "after_hours_usb", "files", "emails", "emails_external",
     "emails_ext_attach", "mass_emails", "leak", "job", "keylog", "other_pc_logons"]
IDX = {k: i for i, k in enumerate(F)}
WEIGHTS = {"new_after_hours": 1.0, "new_usb": 1.5, "usb_spike": 1.5, "file_spike": 1.0, "leak_site": 3.0,
           "job_search": 1.0, "keylogger": 3.0, "other_pc": 0.5, "mass_email": 1.0, "ext_email_attach": 1.5}
PATTERN_WEIGHTS = {"P1": 5.0, "P2": 4.0, "P3": 5.0, "P4": 5.0}
DEPARTURE_BONUS = 2.0


@dataclass
class Activity:
    user: str
    ts: datetime
    kind: str             # logon | logoff | usb_connect | usb_disconnect | file | email | http
    pc: str = ""
    detail: dict = field(default_factory=dict)
    ref: str | None = None


def attachment_count(value) -> int:
    """r4.2 gives a number; r5.x+ gives attachment names and sizes separated by ';' (e.g. 'a.doc(1234);b.pdf(99)')."""
    v = str(value or "").strip()
    if not v:
        return 0
    try:
        return int(float(v))
    except ValueError:
        return sum(1 for part in v.split(";") if part.strip())


def is_after_hours(ts: datetime) -> bool:
    return ts.weekday() >= 5 or not (WORK_START <= ts.hour < WORK_END)


class InsiderAnalyzer:
    def __init__(self, internal_domain: str = "dtaa.com", keep_refs: bool = False, logs_end: date | None = None):
        self.internal = internal_domain.lower()
        self.logs_end = logs_end  # when the organisation's log export ends (for single-person cases)
        self.keep_refs = keep_refs
        self.days: dict[str, dict[date, list[int]]] = defaultdict(dict)
        self.refs: dict[tuple[str, date, str], list[str]] = defaultdict(list)
        self.pc_logons: dict[str, Counter] = defaultdict(Counter)
        self.user_pcs_by_day: dict[tuple[str, date], set[str]] = defaultdict(set)
        self.first_day: date | None = None
        self.last_day: date | None = None

    # ------------------------------------------------------------- ingestion
    def _bump(self, a: Activity, key: str, n: int = 1) -> None:
        d = a.ts.date()
        row = self.days[a.user].get(d)
        if row is None:
            row = self.days[a.user][d] = [0] * len(F)
        row[IDX[key]] += n
        if self.keep_refs and a.ref and key != "emails" and len(self.refs[(a.user, d, key)]) < 5:
            self.refs[(a.user, d, key)].append(a.ref)

    def add(self, a: Activity) -> None:
        d = a.ts.date()
        self.first_day = d if self.first_day is None or d < self.first_day else self.first_day
        self.last_day = d if self.last_day is None or d > self.last_day else self.last_day
        if a.kind == "logon":
            self._bump(a, "logons")
            if is_after_hours(a.ts):
                self._bump(a, "after_hours_logons")
            if a.pc:
                self.pc_logons[a.user][a.pc] += 1
                self.user_pcs_by_day[(a.user, d)].add(a.pc)
        elif a.kind == "usb_connect":
            self._bump(a, "usb")
            if is_after_hours(a.ts):
                self._bump(a, "after_hours_usb")
        elif a.kind == "file":
            self._bump(a, "files")
        elif a.kind == "email":
            self._bump(a, "emails")
            recips = [r.strip().lower() for f in ("to", "cc", "bcc") for r in (a.detail.get(f) or "").split(";") if r.strip()]
            sender = (a.detail.get("from") or "").lower()
            external = [r for r in recips if not r.endswith("@" + self.internal)]
            if sender.endswith("@" + self.internal) and external:
                self._bump(a, "emails_external")
                if attachment_count(a.detail.get("attachments")) > 0:
                    self._bump(a, "emails_ext_attach")
            if len(recips) >= MASS_EMAIL_RECIPIENTS:
                self._bump(a, "mass_emails")
        elif a.kind == "http":
            text = f"{a.detail.get('url', '')} {a.detail.get('content', '')[:300]}"
            url = a.detail.get("url", "")
            if LEAK_RE.search(url):
                self._bump(a, "leak")
            if JOB_RE.search(url):
                self._bump(a, "job")
            if KEYLOG_RE.search(text):
                self._bump(a, "keylog")
        else:  # logoff, usb_disconnect: activity only
            if d not in self.days[a.user]:
                self.days[a.user][d] = [0] * len(F)

    # -------------------------------------------------------------- analysis
    def _primary_pcs(self) -> dict[str, str]:
        return {u: c.most_common(1)[0][0] for u, c in self.pc_logons.items() if c}

    def analyse(self, version: str = "v1") -> list[dict]:
        if version not in ("v1", "v2"):
            raise ValueError(f"unknown detector version {version!r}")
        primary = self._primary_pcs()
        owner_of = defaultdict(set)
        for u, pc in primary.items():
            owner_of[pc].add(u)
        end = max(d for d in (self.last_day, self.logs_end) if d is not None) if (self.last_day or self.logs_end) else None
        results = []
        for user, days in self.days.items():
            ordered = sorted(days)
            seen_pcs: set[str] = set()
            prior = {"active": 0, "after_hours": 0, "usb_days": 0, "usb_total": 0, "file_days": 0, "file_total": 0,
                     "job_days": 0, "mass_days": 0, "ext_days": 0, "ext_total": 0}
            indicators: list[dict] = []
            for d in ordered:
                row = days[d]
                c = {k: row[IDX[k]] for k in F}
                pcs_today = self.user_pcs_by_day.get((user, d), set())
                # logons to someone else's dedicated PC that this user never used before
                foreign = sorted(pc for pc in pcs_today if pc not in seen_pcs and owner_of.get(pc) and user not in owner_of[pc])
                enough = prior["active"] >= MIN_HISTORY_DAYS

                def add(kind: str, why: str, keys: tuple[str, ...]):
                    refs = [r for k in keys for r in self.refs.get((user, d, k), [])][:5]
                    indicators.append({"day": d.isoformat(), "indicator": kind, "weight": WEIGHTS[kind],
                                       "reason": why, "refs": refs})

                if c["after_hours_logons"] and enough and prior["after_hours"] / prior["active"] < RARE_FRACTION:
                    add("new_after_hours", f"logged on after hours ({c['after_hours_logons']}x); did so on only "
                        f"{prior['after_hours']} of {prior['active']} earlier active days", ("after_hours_logons",))
                if c["usb"] and enough and prior["usb_days"] / prior["active"] < RARE_FRACTION:
                    add("new_usb", f"used a USB drive ({c['usb']} connects); did so on only {prior['usb_days']} of "
                        f"{prior['active']} earlier active days", ("usb",))
                elif c["usb"] and prior["usb_days"] >= 5:
                    normal = prior["usb_total"] / prior["usb_days"]
                    if c["usb"] >= max(4, SPIKE_FACTOR * normal):
                        add("usb_spike", f"{c['usb']} USB connects vs a normal {normal:.1f} on USB days", ("usb",))
                if c["files"] and prior["file_days"] >= 5:
                    normal = prior["file_total"] / prior["file_days"]
                    if c["files"] >= max(10, SPIKE_FACTOR * normal):
                        add("file_spike", f"{c['files']} file copies vs a normal {normal:.1f}", ("files",))
                if c["leak"]:
                    add("leak_site", f"visited a leak / paste site ({c['leak']}x)", ("leak",))
                if c["job"] >= 2 and (not enough or prior["job_days"] / max(prior["active"], 1) < 0.1):
                    add("job_search", f"{c['job']} visits to job-search sites", ("job",))
                if c["keylog"]:
                    add("keylogger", f"keylogger-related download or page ({c['keylog']}x)", ("keylog",))
                if foreign and enough:
                    owners = ", ".join(sorted({o for pc in foreign for o in owner_of[pc]}))
                    add("other_pc", f"logged on to {', '.join(foreign)} (dedicated PC of {owners}) for the first time",
                        ("logons",))
                if c["mass_emails"] and prior["mass_days"] == 0 and enough:
                    add("mass_email", f"sent an e-mail to {MASS_EMAIL_RECIPIENTS}+ recipients for the first time",
                        ("mass_emails",))
                if c["emails_ext_attach"] and enough:
                    if prior["ext_days"] / prior["active"] < RARE_FRACTION:
                        add("ext_email_attach", f"sent {c['emails_ext_attach']} e-mail(s) with attachments outside the "
                            f"organisation; did so on only {prior['ext_days']} of {prior['active']} earlier active days",
                            ("emails_ext_attach",))
                    elif prior["ext_days"] >= 5:
                        normal = prior["ext_total"] / prior["ext_days"]
                        if c["emails_ext_attach"] >= max(4, SPIKE_FACTOR * normal):
                            add("ext_email_attach", f"{c['emails_ext_attach']} external e-mails with attachments vs a "
                                f"normal {normal:.1f}", ("emails_ext_attach",))
                # update history after judging the day
                if c["logons"] or any(row):
                    prior["active"] += 1
                prior["after_hours"] += bool(c["after_hours_logons"])
                prior["usb_days"] += bool(c["usb"])
                prior["usb_total"] += c["usb"]
                prior["file_days"] += bool(c["files"])
                prior["file_total"] += c["files"]
                prior["job_days"] += c["job"] >= 2
                prior["mass_days"] += bool(c["mass_emails"])
                prior["ext_days"] += bool(c["emails_ext_attach"])
                prior["ext_total"] += c["emails_ext_attach"]
                seen_pcs |= pcs_today
            if version == "v1":
                indicators = [i for i in indicators if i["indicator"] not in V2_ONLY_INDICATORS]
            if not indicators:
                continue
            patterns = _patterns(indicators, version)
            departed = bool(ordered) and end is not None and (end - ordered[-1]).days >= DEPARTURE_GAP_DAYS
            if version == "v1":
                score = sum(i["weight"] for i in indicators)
            else:
                score = _capped_weight(indicators)
            score += sum(PATTERN_WEIGHTS[p["pattern"]] for p in patterns)
            if departed:
                last = ordered[-1]
                near = [i for i in indicators if (last - date.fromisoformat(i["day"])).days <= 30
                        and i["indicator"] in ("new_usb", "usb_spike", "file_spike", "leak_site", "keylogger", "mass_email")]
                if near:
                    score += DEPARTURE_BONUS
            results.append({
                "user": user, "score": round(score, 2),
                "flagged": (score >= FLAG_SCORE or bool(patterns)) if version == "v1" else
                           bool({i["indicator"] for i in indicators} & ACTION_INDICATORS)
                           and (score >= FLAG_SCORE or bool(patterns)),
                "patterns": patterns, "indicators": indicators, "departed": departed,
                "last_active": ordered[-1].isoformat() if ordered else None,
                "primary_pc": primary.get(user),
                "flagged_days": sorted({i["day"] for i in indicators}),
            })
        results.sort(key=lambda r: (-r["score"], r["user"]))
        return results


def _capped_weight(ind: list[dict]) -> float:
    """v2: each indicator kind adds its weight once per V2_REPEAT_WINDOW_DAYS-day stretch."""
    total, last_counted = 0.0, {}
    for i in sorted(ind, key=lambda i: i["day"]):
        d = date.fromisoformat(i["day"])
        prev = last_counted.get(i["indicator"])
        if prev is None or (d - prev).days >= V2_REPEAT_WINDOW_DAYS:
            total += i["weight"]
            last_counted[i["indicator"]] = d
    return total


def _patterns(ind: list[dict], version: str = "v1") -> list[dict]:
    by = defaultdict(list)
    for i in ind:
        by[i["indicator"]].append(date.fromisoformat(i["day"]))
    out = []

    def within(a: list[date], b: list[date], days: int, after: bool = False) -> tuple[date, date] | None:
        for x in a:
            for y in b:
                if (0 <= (y - x).days <= days) if after else abs((y - x).days) <= days:
                    return x, y
        return None

    leak = by["leak_site"]
    usb = by["new_usb"] + by["usb_spike"]
    if leak and usb and by["new_after_hours"] and within(usb, leak, PATTERN_WINDOW_DAYS) \
            and within(by["new_after_hours"], leak, PATTERN_WINDOW_DAYS):
        out.append({"pattern": "P1", "label": "After-hours work, new USB use and a leak-site visit within two weeks",
                    "days": sorted({d.isoformat() for d in leak + usb + by["new_after_hours"]})})
    theft = by["usb_spike"] + by["new_usb"] + by["file_spike"]
    hit = within(by["job_search"], theft, JOB_TO_THEFT_DAYS, after=True) if by["job_search"] else None
    if hit:
        out.append({"pattern": "P2", "label": "Job hunting followed by a USB / file-copy burst",
                    "days": sorted({d.isoformat() for d in by["job_search"] + theft})})
    follow = by["other_pc"] + by["mass_email"]
    if by["keylogger"] and within(by["keylogger"], follow + usb, PATTERN_WINDOW_DAYS, after=True):
        out.append({"pattern": "P3", "label": "Keylogger download, then another person's machine / mass e-mail",
                    "days": sorted({d.isoformat() for d in by["keylogger"] + follow + usb})})
    if version == "v2" and by["other_pc"] and by["ext_email_attach"] \
            and within(by["other_pc"], by["ext_email_attach"], PATTERN_WINDOW_DAYS, after=True):
        out.append({"pattern": "P4", "label": "Logged on to another person's PC, then unusual external e-mail with attachments",
                    "days": sorted({d.isoformat() for d in by["other_pc"] + by["ext_email_attach"]})})
    return out


def analyse(activities: Iterable[Activity], internal_domain: str = "dtaa.com", keep_refs: bool = False,
            logs_end: date | None = None, version: str = "v1") -> list[dict]:
    a = InsiderAnalyzer(internal_domain, keep_refs, logs_end)
    for act in activities:
        a.add(act)
    return a.analyse(version)
