"""Windows event logs: Event Viewer XML exports, `wevtutil qe <log> /f:xml` output and .evtx files.

All three carry the same per-record XML (System + EventData/UserData). .evtx
files are decoded with the optional `python-evtx` package (pip install
python-evtx); XML exports need nothing extra.

Each record becomes one event. Times come from System/TimeCreated, which is
UTC, so no time zone is assumed. Recognised records get a readable action:

  Security   4624 logon, 4625 logon_failed, 4720 account_created,
             4728/4732/4756 group_member_added, 4688 process_created,
             4698 task_created, 4663 file_access, 1102 log_cleared
  System     7045 service_installed, 104 log_cleared
  Sysmon     1 process_created, 11 file_created, 23/26 file_deleted, 17/18 pipe_created/connected
  Security   5145 share_access (network share / named pipe access)
  Defender   5001 defender_disabled
1102 and 104 count as "log cleared" only when written by Microsoft-Windows-Eventlog,
and 5001 only from Defender, as Windows does; the same numbers from other
providers mean other things.
Anything else is kept as "windows_event" with its fields, so nothing is lost.

Entities added from fields: IP addresses, user accounts (DOMAIN\\user) and the
computer name, so Security, System and Sysmon logs of the same incident link up.

Traceability: locator gives the record number (EventRecordID) and the record's
position in the file; attributes.fields keeps every EventData/UserData value.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from .common import DraftEvent, UnsupportedEvidence

NAME = "windows_events"
VERSION = "1.0"

NS_RE = re.compile(r"^\{[^}]*\}")
ACTIONS = {
    ("security", 4624): "logon", ("security", 4625): "logon_failed", ("security", 4720): "account_created",
    ("security", 4728): "group_member_added", ("security", 4732): "group_member_added",
    ("security", 4756): "group_member_added", ("security", 4688): "process_created",
    ("security", 4698): "task_created", ("security", 4663): "file_access", ("security", 1102): "log_cleared",
    ("system", 7045): "service_installed", ("system", 104): "log_cleared",
    ("sysmon", 1): "process_created", ("sysmon", 11): "file_created", ("sysmon", 23): "file_deleted",
    ("sysmon", 26): "file_deleted", ("defender", 5001): "defender_disabled",
    ("sysmon", 17): "pipe_created", ("sysmon", 18): "pipe_connected", ("security", 5145): "share_access",
}
# Some event IDs mean the documented thing only when written by a specific source;
# 104 or 1102 from another provider is a different event.
REQUIRED_PROVIDER = {1102: "eventlog", 104: "eventlog", 5001: "defender"}
LOGON_TYPES = {"2": "interactive", "3": "network", "4": "batch", "5": "service", "7": "unlock",
               "8": "network cleartext", "9": "new credentials", "10": "remote desktop", "11": "cached"}


def _local(tag: str) -> str:
    return NS_RE.sub("", tag)


def _family(channel: str, provider: str) -> str:
    c, p = channel.lower(), provider.lower()
    if "sysmon" in c or "sysmon" in p:
        return "sysmon"
    if "defender" in c or "defender" in p:
        return "defender"
    if c == "security" or "security-auditing" in p:
        return "security"
    if c == "system":
        return "system"
    return c or p


def parse_record(event: ET.Element) -> dict | None:
    """One <Event> element -> normalised dict."""
    sys_el = next((c for c in event if _local(c.tag) == "System"), None)
    if sys_el is None:
        return None
    s = {_local(c.tag): c for c in sys_el}
    try:
        event_id = int((s["EventID"].text or "").strip())
    except (KeyError, ValueError):
        return None
    tc = s.get("TimeCreated")
    raw_time = tc.get("SystemTime") if tc is not None else None
    if not raw_time:
        return None
    t = raw_time.strip().replace("Z", "+00:00")
    t = re.sub(r"(\.\d{6})\d+", r"\1", t)  # Windows writes 7 fractional digits
    ts = datetime.fromisoformat(t)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    provider = s["Provider"].get("Name", "") if "Provider" in s else ""
    channel = (s["Channel"].text or "") if "Channel" in s else ""
    fields: dict[str, str] = {}
    for part in event:
        if _local(part.tag) in ("EventData", "UserData"):
            for i, el in enumerate(part.iter()):
                if el is part:
                    continue
                name = el.get("Name") or _local(el.tag)
                if el.text and el.text.strip() and not list(el):
                    fields[name if name not in fields else f"{name}_{i}"] = el.text.strip()
    return {
        "time": ts, "time_original": raw_time.strip(), "event_id": event_id, "provider": provider,
        "channel": channel, "family": _family(channel, provider),
        "computer": (s["Computer"].text or "").strip() if "Computer" in s else "",
        "record_id": (s["EventRecordID"].text or "").strip() if "EventRecordID" in s else "",
        "fields": fields,
    }


def _records_from_xml(path: Path):
    data = Path(path).read_bytes()
    text = data.decode("utf-16") if data.startswith((b"\xff\xfe", b"\xfe\xff")) else data.decode("utf-8", "replace")
    text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text.lstrip("﻿"))
    if not re.match(r"\s*<Events[\s>]", text):
        text = f"<Events>{text}</Events>"  # wevtutil writes bare <Event> elements
    if re.search(r"<!(DOCTYPE|ENTITY)", text[:65536], re.IGNORECASE):
        # event-log exports never declare a DTD; refusing them rules out entity-expansion tricks
        raise UnsupportedEvidence("XML with DOCTYPE/ENTITY declarations is not accepted as an event log")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise UnsupportedEvidence(f"the XML event log is damaged or incomplete ({exc})") from exc
    for ev in root:
        if _local(ev.tag) == "Event":
            yield ev


def _records_from_evtx(path: Path):
    try:
        from Evtx.Evtx import Evtx
    except ImportError as exc:
        raise RuntimeError("reading .evtx needs the python-evtx package (pip install python-evtx)") from exc
    with Evtx(str(path)) as log:
        for rec in log.records():
            try:
                yield ET.fromstring(rec.xml())
            except ET.ParseError:
                continue


def unavailable_evtx() -> str | None:
    try:
        import Evtx.Evtx  # noqa: F401
    except ImportError:
        return "reading .evtx needs the python-evtx package (pip install python-evtx)"
    return None


def sniff(path: Path) -> bool:
    if Path(path).suffix.lower() == ".evtx":
        return True
    head = Path(path).read_bytes()[:4096]
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        head = head.decode("utf-16", "replace").encode()
    return b"<Event" in head and b"schemas.microsoft.com/win/2004/08/events/event" in head


def _account(fields: dict, prefix: str) -> str | None:
    user = fields.get(f"{prefix}UserName")
    if not user or user in ("-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON") or user.endswith("$"):
        return None
    dom = fields.get(f"{prefix}DomainName")
    return f"{dom}\\{user}".lower() if dom and dom != "-" else user.lower()


def summarise(r: dict) -> tuple[str, str, str | None]:
    """(action, readable text, actor) for a normalised record."""
    f, fam, eid = r["fields"], r["family"], r["event_id"]
    action = ACTIONS.get((fam, eid), "windows_event")
    need = REQUIRED_PROVIDER.get(eid)
    if need and need not in r["provider"].lower():
        action = "windows_event"
    actor = _account(f, "Target") if eid in (4624, 4625, 4720) else _account(f, "Subject")
    if action == "logon":
        lt = LOGON_TYPES.get(f.get("LogonType", ""), f.get("LogonType", "?"))
        text = f"Logon ({lt}) as {actor or f.get('TargetUserName')} from {f.get('IpAddress', '-')} on {r['computer']}"
    elif action == "logon_failed":
        text = f"Failed logon for {f.get('TargetUserName', '?')} from {f.get('IpAddress', '-')} on {r['computer']}"
    elif action == "account_created":
        text = f"Account {f.get('TargetUserName')} created by {f.get('SubjectUserName')}"
    elif action == "group_member_added":
        text = f"{f.get('MemberName') or f.get('MemberSid')} added to group {f.get('TargetUserName')} by {f.get('SubjectUserName')}"
    elif action == "process_created":
        cmd = f.get("CommandLine") or f.get("NewProcessName") or f.get("Image")
        user = f.get("User") or actor or f.get("SubjectUserName")
        actor = (user or "").lower() or actor
        text = f"Process started by {user}: {cmd}"
    elif action == "service_installed":
        text = f"Service installed: {f.get('ServiceName')} -> {f.get('ImagePath')} (account {f.get('AccountName', '-')})"
    elif action == "task_created":
        text = f"Scheduled task created: {f.get('TaskName')} by {f.get('SubjectUserName')}"
    elif action == "log_cleared":
        text = f"Event log cleared ({r['channel']}) by {f.get('SubjectUserName') or f.get('Channel') or '?'}"
    elif action == "file_created":
        text = f"File created: {f.get('TargetFilename')} by {f.get('Image')}"
    elif action == "file_deleted":
        text = f"File deleted: {f.get('TargetFilename')} by {f.get('Image')}"
    elif action == "file_access":
        text = f"File access: {f.get('ObjectName')} by {f.get('SubjectUserName')} ({f.get('AccessList', '').strip()})"
    elif action == "defender_disabled":
        text = "Microsoft Defender real-time protection disabled"
    elif action in ("pipe_created", "pipe_connected"):
        text = f"Named pipe {f.get('PipeName')} {'created' if action == 'pipe_created' else 'connected'} by {f.get('Image')}"
    elif action == "share_access":
        text = (f"Share access {f.get('ShareName')}\\{f.get('RelativeTargetName', '')} by {f.get('SubjectUserName')} "
                f"from {f.get('IpAddress', '-')}")
    else:
        text = f"Event {eid} from {r['provider'] or r['channel']}"
    return action, text, actor


def parse(path: Path, source_name: str = "") -> list[DraftEvent]:
    path = Path(path)
    records = _records_from_evtx(path) if path.suffix.lower() == ".evtx" else _records_from_xml(path)
    out: list[DraftEvent] = []
    for pos, ev in enumerate(records, start=1):
        r = parse_record(ev)
        if r is None:
            continue
        action, text, actor = summarise(r)
        f = r["fields"]
        extra = []
        for key in ("IpAddress", "SourceAddress", "DestinationIp", "SourceIp"):
            ip = f.get(key)
            if ip and re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", ip) and ip not in ("127.0.0.1", "0.0.0.0"):
                extra.append({"type": "ipv4", "value": ip, "raw": ip, "start": None, "end": None, "field": f"fields.{key}"})
        for prefix in ("Target", "Subject"):
            acct = _account(f, prefix)
            if acct:
                extra.append({"type": "user_account", "value": acct, "raw": acct, "start": None, "end": None,
                              "field": f"fields.{prefix}UserName"})
        if r["computer"]:
            extra.append({"type": "host", "value": r["computer"].lower(), "raw": r["computer"], "start": None,
                          "end": None, "field": "System.Computer"})
        out.append(DraftEvent(
            timestamp=r["time"], timestamp_original=r["time_original"], actor=actor, action=action, text=text,
            locator={"record": pos, "event_record_id": r["record_id"]},
            time_precision="second",
            attributes={"platform": "windows_events", "event_id": r["event_id"], "channel": r["channel"],
                        "provider": r["provider"], "family": r["family"], "computer": r["computer"], "fields": f},
            extra_entities=extra,
        ))
    return out
