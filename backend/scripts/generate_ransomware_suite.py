"""Generate synthetic ransomware cases as Windows event log XML exports, with answer keys.

Each case folder holds Security.xml, System.xml and Sysmon.xml (some also
Defender.xml) in the format of Event Viewer "Save as XML" / `wevtutil qe /f:xml`,
plus ground_truth.json. Everything is invented: corp.local hosts, documentation
IP ranges (198.51.100.0/24, 203.0.113.0/24), made-up extensions and notes.

  rw01  RDP brute force -> logon -> new admin -> shadow copies deleted -> encryption + notes -> logs cleared.
        The logs are cleared on the server, so the exported files stand for copies forwarded to a central
        log collector (Windows Event Forwarding / SIEM) before clearing, which is how such cases are usually
        reconstructed.
  rw02  no password guessing: a user's PowerShell -> PsExec to the file server -> Defender off ->
        wmic + bcdedit -> encryption on the file server, HTA note
  rw03  brute force, then encryption on TWO computers (workstation and file server)
  rw04  no Sysmon: commands seen in Security 4688, file writes in Security 4663 (object access audit);
        Security log exported as UTF-16, like Event Viewer does
  rw05  BENIGN: IT onboarding (new admin account), backup agent service, `vssadmin list shadows`,
        `wbadmin start backup`, 400 .bak files
  rw06  BENIGN: password typos (9 failures), internal remote desktop, Windows task,
        Recent-files shortcuts (report.pdf.lnk) and build output

Usage (from backend/):  python scripts/generate_ransomware_suite.py [out_dir]
"""
from __future__ import annotations

import json
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.sax.saxutils import escape

NS = "http://schemas.microsoft.com/win/2004/08/events/event"
PROVIDERS = {"security": ("Microsoft-Windows-Security-Auditing", "Security"),
             "security_eventlog": ("Microsoft-Windows-Eventlog", "Security"),  # 1102 "audit log cleared"
             "system": ("Service Control Manager", "System"),
             "eventlog": ("Microsoft-Windows-Eventlog", "System"),
             "sysmon": ("Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational"),
             "defender": ("Microsoft-Windows-Windows Defender", "Microsoft-Windows-Windows Defender/Operational")}
FILE_OF = {"security": "Security.xml", "security_eventlog": "Security.xml", "system": "System.xml", "eventlog": "System.xml", "sysmon": "Sysmon.xml",
           "defender": "Defender.xml"}
DOCS = ["budget", "invoice", "contract", "payroll", "minutes", "plan", "report", "photo", "scan", "design", "notes"]
EXTS = ["docx", "xlsx", "pdf", "jpg", "pptx", "csv"]


class Case:
    def __init__(self, name: str, out: Path, seed: int, summary: str, attack: bool):
        self.name, self.dir, self.rng = name, out / name, random.Random(seed)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.summary, self.attack = summary, attack
        self.events: dict[str, list[tuple[datetime, str]]] = {}
        self.record = 1000 + seed
        self.truth: dict = {"expected_stages": set(), "entry": None, "encryption": [], "ransom_note": None}

    def ev(self, kind: str, t: datetime, eid: int, host: str, data: dict | None = None, user_data: str | None = None):
        prov, channel = PROVIDERS[kind]
        self.record += 1
        body = ""
        if user_data is not None:
            body = f"<UserData>{user_data}</UserData>"
        elif data:
            body = "<EventData>" + "".join(f"<Data Name='{k}'>{escape(str(v))}</Data>" for k, v in data.items()) + "</EventData>"
        st = t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond:06d}0Z"
        xml = (f"<Event xmlns='{NS}'><System><Provider Name='{prov}'/><EventID>{eid}</EventID><Version>0</Version>"
               f"<Level>4</Level><Task>0</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords>"
               f"<TimeCreated SystemTime='{st}'/><EventRecordID>{self.record}</EventRecordID><Correlation/>"
               f"<Execution ProcessID='4' ThreadID='{self.rng.randrange(100, 9000)}'/><Channel>{channel}</Channel>"
               f"<Computer>{host}</Computer><Security/></System>{body}</Event>")
        self.events.setdefault(FILE_OF[kind], []).append((t, xml))

    # ------------------------------------------------------------- building blocks
    def logon(self, t, host, user, ip, ltype="2", domain="CORP"):
        self.ev("security", t, 4624, host, {"SubjectUserName": "-", "TargetUserName": user, "TargetDomainName": domain,
                                            "LogonType": ltype, "IpAddress": ip, "IpPort": self.rng.randrange(1024, 65000),
                                            "WorkstationName": host.split(".")[0]})

    def failed(self, t, host, user, ip):
        self.ev("security", t, 4625, host, {"TargetUserName": user, "TargetDomainName": "CORP", "LogonType": "10",
                                            "IpAddress": ip, "Status": "0xc000006d", "SubStatus": "0xc000006a"})

    def proc(self, t, host, user, cmd, sysmon=True):
        image = cmd.split(" ")[0]
        if sysmon:
            self.ev("sysmon", t, 1, host, {"UtcTime": t.strftime("%Y-%m-%d %H:%M:%S.000"), "Image": image,
                                           "CommandLine": cmd, "User": user, "ParentImage": "C:\\Windows\\explorer.exe"})
        else:
            dom, _, name = user.partition("\\")
            self.ev("security", t, 4688, host, {"SubjectUserName": name or dom, "SubjectDomainName": dom if name else "",
                                                "NewProcessName": image, "CommandLine": cmd})

    def file(self, t, host, path, image="C:\\Windows\\explorer.exe", sysmon=True, user="CORP\\user"):
        if sysmon:
            self.ev("sysmon", t, 11, host, {"UtcTime": t.strftime("%Y-%m-%d %H:%M:%S.000"), "Image": image,
                                            "TargetFilename": path})
        else:
            self.ev("security", t, 4663, host, {"SubjectUserName": user.split("\\")[-1], "SubjectDomainName": "CORP",
                                                "ObjectType": "File", "ObjectName": path, "AccessList": "%%4417",
                                                "AccessMask": "0x2", "ProcessName": image})

    def background(self, host, start, hours, users, sysmon=True):
        r = self.rng
        for h in range(hours):
            base = start + timedelta(hours=h)
            for u in users:
                if r.random() < 0.5:
                    self.logon(base + timedelta(minutes=r.randrange(60)), host, u, f"10.0.{r.randrange(1, 4)}.{r.randrange(10, 200)}",
                               r.choice(["2", "3"]))
                if r.random() < 0.6:
                    self.proc(base + timedelta(minutes=r.randrange(60)), host, f"CORP\\{u}",
                              r.choice(["C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
                                        "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE",
                                        "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE /dde"]), sysmon)
                if r.random() < 0.5:
                    self.file(base + timedelta(minutes=r.randrange(60)), host,
                              f"C:\\Users\\{u}\\Documents\\{r.choice(DOCS)}_{r.randrange(99)}.{r.choice(EXTS)}",
                              "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", sysmon, f"CORP\\{u}")

    def brute(self, t, host, ip, n, targets):
        for i in range(n):
            self.failed(t + timedelta(seconds=4 * i + self.rng.randrange(3)), host, self.rng.choice(targets), ip)
        self.truth["expected_stages"].add("brute_force")
        return t + timedelta(seconds=4 * n + 30)

    def access(self, t, host, ip, user, ltype="10"):
        self.logon(t, host, user, ip, ltype)
        self.truth["expected_stages"].add("initial_access")
        self.truth["entry"] = {"ip": ip, "account": f"corp\\{user}".lower(), "host": host}

    def new_admin(self, t, host, name, by):
        self.ev("security", t, 4720, host, {"TargetUserName": name, "TargetDomainName": "CORP", "SubjectUserName": by,
                                            "SubjectDomainName": "CORP"})
        self.ev("security", t + timedelta(seconds=20), 4732, host,
                {"MemberName": f"CN={name},CN=Users,DC=corp,DC=local", "TargetUserName": "Administrators",
                 "TargetDomainName": "Builtin", "SubjectUserName": by, "SubjectDomainName": "CORP"})
        self.truth["expected_stages"].add("new_admin")

    def clear_logs(self, t, host, by):
        self.ev("security_eventlog", t, 1102, host, user_data=(f"<LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/"
                                                      f"windows/eventlog'><SubjectUserName>{by}</SubjectUserName>"
                                                      f"<SubjectDomainName>CORP</SubjectDomainName></LogFileCleared>"))
        self.ev("eventlog", t + timedelta(seconds=2), 104, host, user_data=(
            "<LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>"
            f"<SubjectUserName>{by}</SubjectUserName><Channel>System</Channel></LogFileCleared>"))
        self.truth["expected_stages"].add("defense_evasion")

    def encrypt(self, t, host, ext, n, process, note, sysmon=True, user="CORP\\user"):
        r = self.rng
        folders = [f"C:\\Shares\\{d}" for d in ("Finance", "HR", "Projects", "Legal", "Sales", "Admin")] + \
                  [f"C:\\Users\\{u}\\Documents" for u in ("anita", "ravi", "john")]
        start = t
        for i in range(n):
            folder = folders[i % len(folders)]
            path = f"{folder}\\{r.choice(DOCS)}_{i:04d}.{r.choice(EXTS)}.{ext}"
            self.file(t, host, path, process, sysmon, user)
            t += timedelta(milliseconds=r.randrange(300, 1400))
        for folder in folders:
            self.file(t, host, f"{folder}\\{note}", process, sysmon, user)
            t += timedelta(milliseconds=200)
        self.truth["expected_stages"] |= {"mass_encryption", "ransom_note"}
        self.truth["encryption"].append({"host": host, "extension": "." + ext, "files": n,
                                         "start_utc": start.astimezone(timezone.utc).isoformat(), "end_utc": None})
        self.truth["ransom_note"] = note
        return t

    def write(self, utf16: set[str] = frozenset()):
        files = {}
        for fname, evs in sorted(self.events.items()):
            evs.sort(key=lambda x: x[0])
            body = "<?xml version=\"1.0\" encoding=\"UTF-%s\"?>\n<Events>" % ("16" if fname in utf16 else "8") + \
                   "\n".join(x for _, x in evs) + "</Events>\n"
            data = body.encode("utf-16") if fname in utf16 else body.encode("utf-8")
            (self.dir / fname).write_bytes(data)
            files[fname.split(".")[0].lower()] = fname
        # last encrypted file time per host, from the written events
        for enc in self.truth["encryption"]:
            times = [t for evs in self.events.values() for t, x in evs
                     if enc["host"] in x and f".{enc['extension'].lstrip('.')}<" in x]
            enc["end_utc"] = max(times).astimezone(timezone.utc).isoformat()
        truth = {"case": self.name, "summary": self.summary, "synthetic": True, "attack": self.attack, "files": files,
                 "expected_stages": sorted(self.truth["expected_stages"]), "entry": self.truth["entry"],
                 "encryption": self.truth["encryption"], "ransom_note": self.truth["ransom_note"]}
        (self.dir / "ground_truth.json").write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8", newline="\n")


T0 = datetime(2026, 10, 17, 9, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
WS, FS = "WS-ACCT07.corp.local", "FS01.corp.local"
USERS = ["anita", "ravi", "john", "meena"]


def rw01(out):
    c = Case("rw01", out, 1, "RDP brute force on the file server, new admin, logs cleared, shadows deleted, encryption", True)
    c.background(FS, T0, 14, USERS)
    t = T0 + timedelta(hours=13, minutes=5)                     # 22:05 IST
    t = c.brute(t, FS, "198.51.100.23", 140, ["administrator", "admin", "backup", "scanner"])
    c.access(t, FS, "198.51.100.23", "backup")
    t += timedelta(minutes=6)
    c.new_admin(t, FS, "svc_helpdesk", "backup")
    t += timedelta(minutes=9)
    c.proc(t, FS, "CORP\\svc_helpdesk", "C:\\Windows\\System32\\vssadmin.exe delete shadows /all /quiet")
    c.truth["expected_stages"].add("recovery_inhibited")
    t += timedelta(minutes=2)
    c.encrypt(t, FS, "krypt9", 320, "C:\\Users\\svc_helpdesk\\AppData\\Local\\Temp\\svch0st.exe", "HOW_TO_RESTORE_FILES.txt")
    c.clear_logs(t + timedelta(minutes=9), FS, "svc_helpdesk")
    c.write()


def rw02(out):
    c = Case("rw02", out, 2, "User PowerShell, PsExec to file server, Defender off, wmic + bcdedit, encryption with HTA note", True)
    c.background(WS, T0, 6, ["priya"])
    c.background(FS, T0, 6, USERS)
    t = T0 + timedelta(hours=3, minutes=12)
    c.proc(t, WS, "CORP\\priya", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -nop -w hidden -enc SQBFAFgA")
    t += timedelta(minutes=20)
    c.proc(t, WS, "CORP\\priya", "C:\\Users\\priya\\AppData\\Local\\Temp\\PsExec.exe \\\\FS01 -s -d cmd.exe")
    c.ev("system", t + timedelta(seconds=5), 7045, FS, {"ServiceName": "PSEXESVC", "ImagePath": "%SystemRoot%\\PSEXESVC.exe",
                                                          "ServiceType": "user mode service", "StartType": "demand start",
                                                          "AccountName": "LocalSystem"})
    c.truth["expected_stages"].add("persistence")
    t += timedelta(minutes=3)
    c.proc(t, FS, "NT AUTHORITY\\SYSTEM", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe "
                                          "Set-MpPreference -DisableRealtimeMonitoring $true")
    c.ev("defender", t + timedelta(seconds=3), 5001, FS, {"Product Name": "Microsoft Defender Antivirus"})
    c.truth["expected_stages"].add("defense_evasion")
    t += timedelta(minutes=2)
    c.proc(t, FS, "NT AUTHORITY\\SYSTEM", "C:\\Windows\\System32\\wbem\\WMIC.exe shadowcopy delete /nointeractive")
    c.proc(t + timedelta(seconds=8), FS, "NT AUTHORITY\\SYSTEM", "C:\\Windows\\System32\\bcdedit.exe /set {default} recoveryenabled No")
    c.truth["expected_stages"].add("recovery_inhibited")
    c.encrypt(t + timedelta(minutes=1), FS, "locked", 260, "C:\\Windows\\Temp\\upd.exe", "!!!READ_ME_TO_DECRYPT!!!.hta")
    c.truth["entry"] = {"ip": None, "account": "nt authority\\system", "host": FS}
    c.write()


def rw03(out):
    c = Case("rw03", out, 3, "RDP brute force on a workstation, then encryption of the workstation and the file server", True)
    c.background(WS, T0, 10, ["anita"])
    c.background(FS, T0, 10, USERS)
    t = T0 + timedelta(hours=5)
    t = c.brute(t, WS, "203.0.113.77", 60, ["anita", "administrator"])
    c.access(t, WS, "203.0.113.77", "anita")
    t += timedelta(minutes=30)
    c.proc(t, WS, "CORP\\anita", "C:\\Windows\\System32\\vssadmin.exe Delete Shadows /All /Quiet")
    c.proc(t + timedelta(seconds=40), WS, "CORP\\anita", "C:\\Windows\\System32\\wbadmin.exe delete catalog -quiet")
    c.truth["expected_stages"].add("recovery_inhibited")
    t = c.encrypt(t + timedelta(minutes=2), WS, "zxq", 120, "C:\\ProgramData\\zx.exe", "RESTORE_MY_FILES.txt")
    c.encrypt(t + timedelta(minutes=3), FS, "zxq", 210, "C:\\ProgramData\\zx.exe", "RESTORE_MY_FILES.txt")
    c.write()


def rw04(out):
    c = Case("rw04", out, 4, "No Sysmon: commands in Security 4688, encryption in 4663 object-access audit, UTF-16 export", True)
    c.background(FS, T0, 8, USERS, sysmon=False)
    t = T0 + timedelta(hours=7, minutes=40)
    t = c.brute(t, FS, "198.51.100.140", 45, ["administrator"])
    c.access(t, FS, "198.51.100.140", "administrator")
    t += timedelta(minutes=4)
    c.proc(t, FS, "CORP\\administrator", "C:\\Windows\\System32\\vssadmin.exe resize shadowstorage /for=C: /on=C: /maxsize=401MB",
           sysmon=False)
    c.truth["expected_stages"].add("recovery_inhibited")
    c.encrypt(t + timedelta(minutes=1), FS, "enc4", 150, "C:\\Users\\administrator\\Desktop\\x.exe", "README_DECRYPT.txt",
              sysmon=False, user="CORP\\administrator")
    c.write(utf16={"Security.xml"})


def rw05(out):
    c = Case("rw05", out, 5, "BENIGN: IT onboarding, backup agent, vssadmin list, wbadmin backup, 400 .bak files", False)
    c.background(FS, T0, 10, USERS)
    t = T0 + timedelta(hours=2)
    for i in range(6):
        c.failed(t + timedelta(minutes=i), FS, "itadmin", "10.0.1.15")
    c.logon(t + timedelta(minutes=7), FS, "itadmin", "10.0.1.15", "10")
    c.new_admin(t + timedelta(minutes=12), FS, "a.sharma", "itadmin")
    c.ev("system", t + timedelta(minutes=30), 7045, FS, {"ServiceName": "BackupAgent", "ImagePath":
                                                          "\"C:\\Program Files\\BackupCo\\agent.exe\" -service",
                                                          "ServiceType": "user mode service", "StartType": "auto start",
                                                          "AccountName": "LocalSystem"})
    c.proc(t + timedelta(minutes=40), FS, "CORP\\itadmin", "C:\\Windows\\System32\\vssadmin.exe list shadows")
    c.proc(t + timedelta(hours=6), FS, "NT AUTHORITY\\SYSTEM", "C:\\Windows\\System32\\wbadmin.exe start backup -backupTarget:E: -quiet")
    tb = t + timedelta(hours=6, minutes=1)
    for i in range(400):
        c.file(tb + timedelta(seconds=i), FS, f"E:\\Backups\\daily\\db_part_{i:04d}.bak", "C:\\Program Files\\BackupCo\\agent.exe")
    c.write()


def rw06(out):
    c = Case("rw06", out, 6, "BENIGN: password typos, internal RDP, Windows task, Recent .lnk shortcuts, build output", False)
    c.background(WS, T0, 10, ["meena"])
    t = T0 + timedelta(hours=1)
    for i in range(9):
        c.failed(t + timedelta(seconds=50 * i), WS, "meena", "10.0.2.45")
    c.logon(t + timedelta(minutes=9), WS, "meena", "10.0.2.45", "10")
    c.ev("security", t + timedelta(hours=1), 4698, WS, {"TaskName": "\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan",
                                                         "SubjectUserName": "SYSTEM",
                                                         "TaskContent": "C:\\Windows\\System32\\usoclient.exe StartScan"})
    for i in range(70):  # Windows "Recent items" shortcuts, through the day
        c.file(t + timedelta(minutes=7 * i), WS, f"C:\\Users\\meena\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\"
                                                  f"{c.rng.choice(DOCS)}_{i}.{c.rng.choice(EXTS)}.lnk")
    tb = t + timedelta(hours=4)
    for i in range(300):  # build output: many files, one normal extension each
        c.file(tb + timedelta(seconds=i), WS, f"C:\\dev\\app\\build\\obj\\module_{i:03d}.obj", "C:\\Tools\\msbuild.exe")
    c.write()


def main(out_dir: str | None = None) -> Path:
    out = Path(out_dir) if out_dir else Path(__file__).resolve().parent.parent / "tests/fixtures/synthetic/ransomware"
    out.mkdir(parents=True, exist_ok=True)
    for f in (rw01, rw02, rw03, rw04, rw05, rw06):
        f(out)
    return out


if __name__ == "__main__":
    print(f"wrote {main(sys.argv[1] if len(sys.argv) > 1 else None)}")
