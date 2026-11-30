"""Ransomware attack reconstruction from Windows event logs.

Works on normalised records (see adapters/windows_events.py) and rebuilds the
usual attack chain, each step citing its events:

  brute_force          >= 10 failed logons from one IP within 10 minutes
  initial_access       a successful network / RDP logon from that IP (or RDP from a public IP)
  new_admin            an account created and/or added to an administrators group
  persistence          a service or scheduled task pointing at a user-writable path, or PsExec-style
                       remote execution (tool name, its named pipes, or access to them over a share)
  defense_evasion      event log cleared, Defender real-time protection turned off
  recovery_inhibited   shadow copies / backups / recovery deleted (vssadmin, wmic, bcdedit, wbadmin, PowerShell)
  mass_encryption      >= 50 files within 10 minutes renamed to <original name>.<same new extension>
  ransom_note          the same note file (README / HOW_TO_DECRYPT ...) dropped in 3+ folders

Encryption is recognised by its signature (an original document name with one
new, shared extension appended), not by volume, so backup jobs that write many
.bak files do not count. Ransomware that replaces names entirely (random names,
no original extension kept) is not recognised by this rule.
"""
from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

BRUTE_FAILS, BRUTE_WINDOW = 10, timedelta(minutes=10)
ENC_FILES, ENC_WINDOW = 50, timedelta(minutes=10)
ACCESS_AFTER_BRUTE = timedelta(hours=24)

RECOVERY_RE = re.compile(
    r"vssadmin(\.exe)?\s+.*delete\s+shadows|vssadmin(\.exe)?\s+.*resize\s+shadowstorage"
    r"|wmic(\.exe)?\s+.*shadowcopy\s+.*delete|bcdedit(\.exe)?\s+.*recoveryenabled\s+no"
    r"|bcdedit(\.exe)?\s+.*bootstatuspolicy\s+ignoreallfailures|wbadmin(\.exe)?\s+.*delete\s+(catalog|systemstatebackup|backup)"
    r"|win32_shadowcopy.*delete|get-wmiobject\s+win32_shadowcopy.*remove", re.IGNORECASE)
DEFENDER_OFF_RE = re.compile(r"set-mppreference\s+.*-disable(realtimemonitoring|ioavprotection|behaviormonitoring)\s+\$?true"
                             r"|sc(\.exe)?\s+(stop|config)\s+windefend", re.IGNORECASE)
USER_WRITABLE_RE = re.compile(r"\\(temp|tmp|users\\[^\\]+\\(appdata|downloads|desktop)|programdata|perflogs|windows\\temp)\\"
                              r"|%temp%|%appdata%|\\\\[^\\]+\\admin\$|powershell.*-e(nc|ncodedcommand)?\s", re.IGNORECASE)
NOTE_RE = re.compile(r"(read[_\- ]?me|how[_\- ]?to|decrypt|restore|recover|ransom|instruction|!!!)", re.IGNORECASE)
NOTE_EXT = {".txt", ".hta", ".html", ".htm", ".rtf", ".url"}
DOC_EXT = {"doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "txt", "csv", "jpg", "jpeg", "png", "gif", "zip", "rar",
           "7z", "sql", "db", "mdb", "accdb", "bak", "vhd", "vhdx", "vmdk", "psd", "dwg", "xml", "json", "odt", "ods",
           "rtf", "mp4", "mov", "eml", "pst", "ost", "py", "js", "java", "cs", "html", "htm", "log", "ini", "key"}
DOUBLE_EXT_RE = re.compile(r"\.([A-Za-z0-9]{1,5})\.([A-Za-z0-9_\-]{2,16})$")
ADMIN_GROUP_RE = re.compile(r"admin", re.IGNORECASE)
# PsExec-style remote execution: known tool pipes, or the -stdin/-stdout/-stderr pipes
# PsExec creates for each session, which keep that suffix even when the tool is renamed.
REMOTE_EXEC_PIPE_RE = re.compile(r"psexesvc|remcom|paexec|csexec|-(stdin|stdout|stderr)$", re.IGNORECASE)

STAGES = [
    ("brute_force", "Password guessing (many failed logons)"),
    ("initial_access", "Attacker logged on"),
    ("new_admin", "New or elevated administrator account"),
    ("persistence", "Suspicious service / scheduled task / PsExec"),
    ("defense_evasion", "Logs cleared or Defender disabled"),
    ("recovery_inhibited", "Shadow copies / backups deleted"),
    ("mass_encryption", "Files encrypted (renamed with a new extension)"),
    ("ransom_note", "Ransom note dropped"),
]


def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local)
    except ValueError:
        return False


IST = ZoneInfo("Asia/Kolkata")


def _who(name: str | None, sid: str | None = None) -> str:
    """Account name for display; Windows writes '-' or '$' when the name is empty."""
    if name and name.strip("-$ "):
        return f"account {name}"
    return f"an unnamed account (SID {sid})" if sid and sid.strip("- ") else f"an unnamed account ({name or 'blank'})"


def _fmt(t: datetime) -> str:
    """Windows logs state UTC explicitly, so showing IST is an exact conversion."""
    return t.astimezone(IST).strftime("%d %b %Y %H:%M:%S IST")


def analyse(records: list[dict]) -> dict:
    """records: {time (aware UTC), event_id, family, computer, fields, action, ref}."""
    recs = sorted(records, key=lambda r: (r["time"], r.get("ref") or ""))
    st = {k: {"stage": k, "label": l, "matched": False, "event_ids": [], "notes": []} for k, l in STAGES}

    def hit(key: str, refs: list, note: str) -> None:
        s = st[key]
        s["matched"] = True
        s["event_ids"] += [x for x in refs if x and x not in s["event_ids"]]
        if note not in s["notes"]:
            s["notes"].append(note)

    # ---------------------------------------------------- brute force / access
    fails = defaultdict(list)
    for r in recs:
        if r["action"] == "logon_failed":
            fails[r["fields"].get("IpAddress") or r["fields"].get("TargetUserName", "?")].append(r)
    brute_ips: dict[str, datetime] = {}
    for src, rs in fails.items():
        for i in range(len(rs)):
            j = i
            while j + 1 < len(rs) and rs[j + 1]["time"] - rs[i]["time"] <= BRUTE_WINDOW:
                j += 1
            if j - i + 1 >= BRUTE_FAILS:
                brute_ips[src] = rs[i]["time"]
                targets = Counter(x["fields"].get("TargetUserName", "?") for x in rs)
                hit("brute_force", [x["ref"] for x in rs[i:j + 1]][:10],
                    f"{len(rs)} failed logons from {src} starting {_fmt(rs[i]['time'])} "
                    f"(accounts tried: {', '.join(a for a, _ in targets.most_common(4))})")
                break
    entry = None
    for r in recs:
        if r["action"] != "logon":
            continue
        f = r["fields"]
        ip, lt = f.get("IpAddress", ""), f.get("LogonType", "")
        if ip in brute_ips and r["time"] >= brute_ips[ip] and r["time"] - brute_ips[ip] <= ACCESS_AFTER_BRUTE and lt in ("3", "10"):
            why = f"successful logon from {ip}, the address that was guessing passwords"
        elif lt == "10" and _public(ip):
            why = f"remote desktop logon from public address {ip}"
        else:
            continue
        acct = f"{f.get('TargetDomainName', '')}\\{f.get('TargetUserName', '')}".strip("\\").lower()
        hit("initial_access", [r["ref"]], f"{_fmt(r['time'])}: {why} as {acct} on {r['computer']}")
        if entry is None:
            entry = {"ip": ip, "account": acct, "host": r["computer"], "time": r["time"].isoformat(), "ref": r["ref"]}

    # ----------------------------------------------------- accounts / persistence
    created = {}
    for r in recs:
        f = r["fields"]
        if r["action"] == "account_created":
            created[f.get("TargetUserName", "").lower()] = r
            hit("new_admin", [r["ref"]], f"{_fmt(r['time'])}: {_who(f.get('TargetUserName'), f.get('TargetSid'))} "
                                         f"created by {_who(f.get('SubjectUserName')).removeprefix('account ')}")
        elif r["action"] == "group_member_added" and ADMIN_GROUP_RE.search(f.get("TargetUserName", "")):
            member = f.get("MemberName", "")
            m = re.search(r"CN=([^,]+)", member)
            name = (m.group(1) if m else member).lower()
            shown = _who(name, f.get("MemberSid"))
            hit("new_admin", [r["ref"]], f"{_fmt(r['time'])}: {shown} added to {f.get('TargetUserName')}"
                                         + (" (account created in this incident)" if name in created else ""))
        elif r["action"] == "service_installed":
            img, svc = f.get("ImagePath", ""), f.get("ServiceName", "")
            if USER_WRITABLE_RE.search(img) or svc.upper().startswith("PSEXE") or "%comspec%" in img.lower():
                hit("persistence", [r["ref"]], f"{_fmt(r['time'])}: service {svc} -> {img}")
        elif r["action"] == "task_created":
            content = " ".join(f.values())
            if USER_WRITABLE_RE.search(content):
                hit("persistence", [r["ref"]], f"{_fmt(r['time'])}: scheduled task {f.get('TaskName')} runs from a user-writable path")
        elif r["action"] in ("pipe_created", "pipe_connected") and REMOTE_EXEC_PIPE_RE.search(f.get("PipeName", "")):
            hit("persistence", [r["ref"]], f"{_fmt(r['time'])}: remote-execution pipe {f.get('PipeName')} on {r['computer']}")
        elif (r["action"] == "share_access" and f.get("ShareName", "").upper().endswith("IPC$")
              and REMOTE_EXEC_PIPE_RE.search(f.get("RelativeTargetName", ""))):
            hit("persistence", [r["ref"]], f"{_fmt(r['time'])}: remote-execution pipe {f.get('RelativeTargetName')} "
                                           f"opened over the network from {f.get('IpAddress', '?')} on {r['computer']}")
        elif r["action"] == "log_cleared":
            hit("defense_evasion", [r["ref"]], f"{_fmt(r['time'])}: {r['channel'] or 'event'} log cleared on {r['computer']}")
        elif r["action"] == "defender_disabled":
            hit("defense_evasion", [r["ref"]], f"{_fmt(r['time'])}: Defender real-time protection disabled on {r['computer']}")
        elif r["action"] == "process_created":
            cmd = f.get("CommandLine") or f.get("NewProcessName") or f.get("Image") or ""
            if RECOVERY_RE.search(cmd):
                hit("recovery_inhibited", [r["ref"]], f"{_fmt(r['time'])} on {r['computer']}: {cmd[:160]}")
            if DEFENDER_OFF_RE.search(cmd):
                hit("defense_evasion", [r["ref"]], f"{_fmt(r['time'])}: Defender turned off by command: {cmd[:120]}")
            if re.search(r"psexe(c|svc)", cmd, re.IGNORECASE):
                hit("persistence", [r["ref"]], f"{_fmt(r['time'])}: PsExec used on {r['computer']}")

    # ----------------------------------------------------------- encryption
    renamed = defaultdict(list)  # (host, new_ext) -> [(time, path, ref, image)]
    notes = defaultdict(list)    # note basename -> [(time, folder, ref, host)]
    for r in recs:
        f = r["fields"]
        path = None
        if r["action"] == "file_created":
            path = f.get("TargetFilename")
        elif r["action"] == "file_access":
            access = (f.get("AccessList", "") + " " + f.get("AccessMask", "")).lower()
            if "writedata" in access or "%%4417" in access or f.get("AccessMask") == "0x2":
                path = f.get("ObjectName")
        if not path:
            continue
        base = re.split(r"[\\/]", path)[-1]
        folder = path[: len(path) - len(base)].rstrip("\\/").lower()
        m = DOUBLE_EXT_RE.search(base)
        if m and m.group(1).lower() in DOC_EXT and m.group(2).lower() not in DOC_EXT:
            renamed[(r["computer"], m.group(2).lower())].append((r["time"], path, r["ref"], f.get("Image", "")))
        ext = "." + base.rsplit(".", 1)[-1].lower() if "." in base else ""
        if ext in NOTE_EXT and NOTE_RE.search(base):
            notes[base.lower()].append((r["time"], folder, r["ref"], r["computer"], base))
    encryption = []
    for (host, ext), items in renamed.items():
        items.sort()
        best = (0, 0)
        j = 0
        for i in range(len(items)):
            while items[i][0] - items[j][0] > ENC_WINDOW:
                j += 1
            if i - j + 1 > best[1] - best[0]:
                best = (j, i + 1)
        if best[1] - best[0] >= ENC_FILES:
            folders = {re.split(r"[\\/][^\\/]+$", p)[0].lower() for _, p, _, _ in items}
            proc = Counter(img for _, _, _, img in items if img).most_common(1)
            enc = {"host": host, "extension": "." + ext, "files": len(items), "folders": len(folders),
                   "start_utc": items[0][0].isoformat(), "end_utc": items[-1][0].isoformat(),
                   "process": proc[0][0] if proc else None}
            encryption.append(enc)
            hit("mass_encryption", [x[2] for x in items[:6]],
                f"{host}: {len(items)} files in {len(folders)} folders renamed to *.{ext} between "
                f"{_fmt(items[0][0])} and {_fmt(items[-1][0])}" + (f" by {enc['process']}" if enc["process"] else ""))
    ransom_notes = []
    for name, items in notes.items():
        folders = {x[1] for x in items}
        if len(folders) >= 3:
            ransom_notes.append({"name": items[0][4], "copies": len(items), "folders": len(folders),
                                 "host": items[0][3], "first_utc": min(x[0] for x in items).isoformat()})
            hit("ransom_note", [x[2] for x in items[:4]], f"note '{items[0][4]}' written to {len(folders)} folders")

    stages = list(st.values())
    m = st["mass_encryption"]["matched"]
    matched = m or (st["recovery_inhibited"]["matched"] and (st["ransom_note"]["matched"] or st["defense_evasion"]["matched"]))
    confidence = ("high" if m and (st["recovery_inhibited"]["matched"] or st["ransom_note"]["matched"])
                  else "medium" if matched else "low")
    if entry is None and matched:  # fall back to whoever ran the recovery-inhibiting commands
        for r in recs:
            if r["action"] == "process_created" and RECOVERY_RE.search(r["fields"].get("CommandLine", "")):
                entry = {"ip": None, "account": (r["fields"].get("User") or r["fields"].get("SubjectUserName") or "").lower(),
                         "host": r["computer"], "time": r["time"].isoformat(), "ref": r["ref"]}
                break
    return {"matched": matched, "confidence": confidence, "stages": stages, "entry": entry,
            "encryption": sorted(encryption, key=lambda e: e["start_utc"]), "ransom_notes": ransom_notes,
            "brute_force_ips": sorted(brute_ips),
            "new_accounts": sorted(created)}


def single_indicator_baseline(records: list[dict]) -> bool:
    """Naive alerting: raise an alarm on ANY one classic indicator, with no chain logic."""
    for r in records:
        f = r["fields"]
        if r["action"] in ("log_cleared", "account_created", "service_installed", "defender_disabled"):
            return True
        if r["action"] == "process_created" and re.search(r"vssadmin|wbadmin|bcdedit|shadowcopy",
                                                          f.get("CommandLine", ""), re.IGNORECASE):
            return True
    return False
