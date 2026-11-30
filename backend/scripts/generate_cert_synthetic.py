"""Generate a small synthetic dataset in the CERT Insider Threat r4.2 format.

For development and tests while the real r4.2 release (about 1,000 users) is
used for the actual evaluation. Same files, columns, date style and answer-key
layout as CERT, so scripts/evaluate_cert.py runs unchanged on both.

Organisation: 40 users, 70 days, domain dtaa.com. Normal habits vary per user:
start time and day length, some habitual after-hours workers, routine USB
users, occasional job-site browsing, logons to colleagues' PCs, external
e-mail with attachments for customer-facing staff.

Planted insiders (answers/insiders.csv), following CERT's scenario ideas:
  scenario 1 (x2)  starts working after hours, starts using USB, uploads to a leak site, leaves
  scenario 2 (x2)  job hunting, then a USB burst far above their normal, leaves
  scenario 3 (x1)  admin downloads a keylogger, uses it on the supervisor's machine
                   with a USB drive; the supervisor's account then sends a mass e-mail; leaves
Decoys (not insiders): a new after-hours worker (deadline), a new legitimate USB
user, a heavy job-site browser who steals nothing, and a normal leaver.

Usage (from backend/):  python scripts/generate_cert_synthetic.py [out_dir]
"""
from __future__ import annotations

import csv
import json
import random
import string
import sys
from datetime import datetime, timedelta
from pathlib import Path

SEED = 4242
N_USERS = 40
N_DAYS = 70
START = datetime(2010, 3, 1)
DOMAIN = "dtaa.com"
NORMAL_SITES = ["http://intranet.dtaa.com/home", "http://news.example.test/world", "http://weather.example.test",
                "http://docs.vendor.test/manual", "http://wiki.dtaa.com/projects", "http://shop.example.test/deals",
                "http://sports.example.test/cricket", "http://mail.portal.test/inbox"]
JOB_SITES = ["http://www.careerbuilder.test/jobs/search", "http://www.monster.com/jobs/it", "http://www.indeed.test/q=analyst",
             "http://www.simplyhired.test/search", "http://jobhuntersbible.test/tips"]
EXTERNAL = ["partner@client.test", "sales@vendor.test", "me.personal@gmail.test", "hr@competitor.test"]


def fmt(ts: datetime) -> str:
    return ts.strftime("%m/%d/%Y %H:%M:%S")


class Gen:
    def __init__(self, out: Path):
        self.out, self.rng = out, random.Random(SEED)
        self.rows = {k: [] for k in ("logon", "device", "file", "email", "http")}
        self.incident: dict[str, list[list[str]]] = {}

    def rid(self) -> str:
        r = self.rng
        part = lambda n: "".join(r.choice(string.ascii_uppercase + string.digits) for _ in range(n))
        return "{" + f"{part(4)}-{part(8)}-{part(8)}" + "}"

    def emit(self, kind: str, row: list, mal_user: str | None = None) -> None:
        row = [self.rid(), fmt(row[0])] + [str(x) for x in row[1:]]
        self.rows[kind].append(row)
        if mal_user:
            self.incident.setdefault(mal_user, []).append([kind] + row)

    def write(self) -> None:
        headers = {"logon": ["id", "date", "user", "pc", "activity"], "device": ["id", "date", "user", "pc", "activity"],
                   "file": ["id", "date", "user", "pc", "filename", "content"],
                   "email": ["id", "date", "user", "pc", "to", "cc", "bcc", "from", "size", "attachments", "content"],
                   "http": ["id", "date", "user", "pc", "url", "content"]}
        for kind, rows in self.rows.items():
            rows.sort(key=lambda r: (datetime.strptime(r[1], "%m/%d/%Y %H:%M:%S"), r[2], r[0]))
            with open(self.out / f"{kind}.csv", "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f, lineterminator="\n")
                w.writerow(headers[kind])
                w.writerows(rows)


def main(out_dir: str | None = None) -> Path:
    out = Path(out_dir) if out_dir else Path(__file__).resolve().parent.parent / "tests/fixtures/synthetic/cert_small"
    out.mkdir(parents=True, exist_ok=True)
    g = Gen(out)
    r = g.rng
    users = sorted({"".join(r.choice(string.ascii_uppercase) for _ in range(3)) + f"{r.randrange(10000):04d}"
                    for _ in range(N_USERS + 5)})[:N_USERS]
    pcs = {u: f"PC-{r.randrange(1000, 9999)}" for u in users}
    profile = {u: {"start": 8 + r.random() * 1.5, "length": 8 + r.random() * 1.2,
                   "after_hours": False, "usb": False, "jobs": False, "external": False, "visits_other": None}
               for u in users}
    pool = list(users)
    r.shuffle(pool)
    roles = {
        "s1": pool[0:2], "s2": pool[2:4], "s3": pool[4:5], "s3_supervisor": pool[5:6],
        "decoy_after_hours": pool[6:7], "decoy_new_usb": pool[7:8], "decoy_jobs": pool[8:9], "decoy_leaver": pool[9:10],
    }
    for u in pool[10:16]:
        profile[u]["after_hours"] = True
    for u in pool[14:24] + roles["s2"]:
        profile[u]["usb"] = True           # s2 insiders are routine USB users, so their theft is a spike
    for u in pool[22:27]:
        profile[u]["jobs"] = True          # occasional single job-site visits
    for u in pool[25:32]:
        profile[u]["external"] = True
    for u in pool[30:34]:
        profile[u]["visits_other"] = r.choice([x for x in users if x != u])

    days = [START + timedelta(days=i) for i in range(N_DAYS)]
    last_day = {u: days[-1] for u in users}
    insiders = []

    def normal_day(u: str, day: datetime, skip_logoff: bool = False) -> None:
        p = profile[u]
        if day.weekday() >= 5 and not (p["after_hours"] and r.random() < 0.15):
            return
        on = day + timedelta(hours=p["start"] + r.uniform(-0.3, 0.3))
        off = on + timedelta(hours=p["length"] + r.uniform(-0.4, 0.4))
        g.emit("logon", [on, u, pcs[u], "Logon"])
        if p["after_hours"] and r.random() < 0.35:
            late = day + timedelta(hours=20, minutes=r.randrange(0, 90))
            g.emit("logon", [late, u, pcs[u], "Logon"])
            g.emit("logon", [late + timedelta(minutes=r.randrange(20, 70)), u, pcs[u], "Logoff"])
        if p["visits_other"] and r.random() < 0.08:
            t = on + timedelta(hours=2)
            g.emit("logon", [t, u, pcs[p["visits_other"]], "Logon"])
            g.emit("logon", [t + timedelta(minutes=30), u, pcs[p["visits_other"]], "Logoff"])
        for _ in range(r.randrange(3, 7)):
            t = on + timedelta(minutes=r.randrange(10, int(p["length"] * 60) - 10))
            g.emit("http", [t, u, pcs[u], r.choice(NORMAL_SITES), "news report weather project"])
        if p["jobs"] and r.random() < 0.2:
            g.emit("http", [on + timedelta(hours=3), u, pcs[u], r.choice(JOB_SITES), "job opening apply"])
        for _ in range(r.randrange(2, 6)):
            t = on + timedelta(minutes=r.randrange(10, int(p["length"] * 60) - 10))
            to = r.choice([x for x in users if x != u]) + "@" + DOMAIN
            ext = p["external"] and r.random() < 0.3
            g.emit("email", [t, u, pcs[u], r.choice(EXTERNAL[:2]) if ext else to, "", "", f"{u}@{DOMAIN}",
                             r.randrange(2000, 60000), r.randrange(0, 3) if ext else 0, "meeting update report"])
        if p["usb"] and r.random() < 0.4:
            for _ in range(r.randrange(1, 3)):
                t = on + timedelta(minutes=r.randrange(30, int(p["length"] * 60) - 30))
                g.emit("device", [t, u, pcs[u], "Connect"])
                for k in range(r.randrange(1, 4)):
                    g.emit("file", [t + timedelta(minutes=1 + k), u, pcs[u], f"R:\\\\{r.choice(['docs', 'proj'])}\\\\file{r.randrange(999)}.doc",
                                    "quarterly report draft"])
                g.emit("device", [t + timedelta(minutes=15), u, pcs[u], "Disconnect"])
        if not skip_logoff:
            g.emit("logon", [off, u, pcs[u], "Logoff"])

    plans: dict[str, dict] = {u: {} for u in users}

    # ---------------- scenario 1: after hours + new USB + leak site, then leave
    for i, u in enumerate(roles["s1"]):
        d0 = 38 + 7 * i
        span = [days[d0 + k] for k in range(4)]
        def s1(day, u=u, first=span[0]):
            normal_day(u, day)
            t = day + timedelta(hours=22, minutes=r.randrange(0, 40))
            g.emit("logon", [t, u, pcs[u], "Logon"], u)
            g.emit("device", [t + timedelta(minutes=5), u, pcs[u], "Connect"], u)
            for k in range(r.randrange(3, 7)):
                g.emit("file", [t + timedelta(minutes=6 + k), u, pcs[u], f"R:\\\\secret\\\\plan{r.randrange(99)}.pdf",
                                "confidential plans"], u)
            g.emit("http", [t + timedelta(minutes=20), u, pcs[u], "http://wikileaks.org/upload", "upload document leak"], u)
            g.emit("device", [t + timedelta(minutes=30), u, pcs[u], "Disconnect"], u)
            g.emit("logon", [t + timedelta(minutes=45), u, pcs[u], "Logoff"], u)
        for day in span:
            plans[u][day] = s1
        last_day[u] = days[d0 + 5]
        insiders.append((1, u, span[0] + timedelta(hours=22), span[-1] + timedelta(hours=23)))

    # ---------------- scenario 2: job hunting, then USB burst, then leave
    for i, u in enumerate(roles["s2"]):
        j0, theft = 30 + 3 * i, 50 + 4 * i
        def hunt(day, u=u):
            normal_day(u, day)
            for k in range(r.randrange(2, 5)):
                g.emit("http", [day + timedelta(hours=12, minutes=7 * k), u, pcs[u], r.choice(JOB_SITES),
                                "job opening resume apply"], u)
        for k in range(8):
            plans[u][days[j0 + k]] = hunt
        def steal(day, u=u):
            normal_day(u, day)
            t = day + timedelta(hours=16)
            for k in range(r.randrange(8, 13)):
                g.emit("device", [t + timedelta(minutes=10 * k), u, pcs[u], "Connect"], u)
                g.emit("file", [t + timedelta(minutes=10 * k + 2), u, pcs[u], f"R:\\\\clients\\\\list{k}.xls",
                                "customer list pricing"], u)
                g.emit("device", [t + timedelta(minutes=10 * k + 5), u, pcs[u], "Disconnect"], u)
        plans[u][days[theft]] = steal
        plans[u][days[theft + 1]] = steal
        last_day[u] = days[theft + 3]
        insiders.append((2, u, days[j0] + timedelta(hours=12), days[theft + 1] + timedelta(hours=18)))

    # ---------------- scenario 3: keylogger on the supervisor's machine, mass e-mail as supervisor
    (u,) = roles["s3"]
    (sup,) = roles["s3_supervisor"]
    k0 = 44
    def keylog(day, u=u):
        normal_day(u, day)
        g.emit("http", [day + timedelta(hours=13), u, pcs[u], "http://www.softdl.test/keylogger-pro/download",
                        "free keylogger download record keystrokes"], u)
    def plant(day, u=u):
        normal_day(u, day)
        t = day + timedelta(hours=19, minutes=30)
        g.emit("logon", [t, u, pcs[sup], "Logon"], u)
        g.emit("device", [t + timedelta(minutes=3), u, pcs[sup], "Connect"], u)
        g.emit("file", [t + timedelta(minutes=4), u, pcs[sup], "R:\\\\tools\\\\kl.exe", "installer"], u)
        g.emit("device", [t + timedelta(minutes=8), u, pcs[sup], "Disconnect"], u)
        g.emit("logon", [t + timedelta(minutes=10), u, pcs[sup], "Logoff"], u)
    def mass(day, u=u):
        normal_day(u, day)
        t = day + timedelta(hours=10)
        g.emit("logon", [t, sup, pcs[u], "Logon"], u)
        everyone = ";".join(x + "@" + DOMAIN for x in users if x != sup)
        g.emit("email", [t + timedelta(minutes=5), sup, pcs[u], everyone, "", "", f"{sup}@{DOMAIN}", 4000, 0,
                         "urgent layoffs announced all staff"], u)
        g.emit("logon", [t + timedelta(minutes=8), sup, pcs[u], "Logoff"], u)
    plans[u][days[k0]] = keylog
    plans[u][days[k0 + 1]] = plant
    plans[u][days[k0 + 2]] = mass
    last_day[u] = days[k0 + 4]
    insiders.append((3, u, days[k0] + timedelta(hours=13), days[k0 + 2] + timedelta(hours=11)))

    # ---------------- decoys
    (d,) = roles["decoy_after_hours"]
    def deadline(day, u=d):
        normal_day(u, day)
        t = day + timedelta(hours=21)
        g.emit("logon", [t, u, pcs[u], "Logon"])
        g.emit("logon", [t + timedelta(hours=1), u, pcs[u], "Logoff"])
    for k in range(5):
        plans[d][days[40 + k]] = deadline
    (d,) = roles["decoy_new_usb"]
    def new_usb(day, u=d):
        normal_day(u, day)
        t = day + timedelta(hours=11)
        g.emit("device", [t, u, pcs[u], "Connect"])
        g.emit("file", [t + timedelta(minutes=1), u, pcs[u], "R:\\\\slides\\\\talk.ppt", "presentation"])
        g.emit("device", [t + timedelta(minutes=10), u, pcs[u], "Disconnect"])
    for k in range(0, 20, 3):
        plans[d][days[45 + k]] = new_usb
    (d,) = roles["decoy_jobs"]
    def browse(day, u=d):
        normal_day(u, day)
        for k in range(3):
            g.emit("http", [day + timedelta(hours=13, minutes=5 * k), u, pcs[u], r.choice(JOB_SITES), "job opening"])
    for k in range(10):
        plans[d][days[35 + k]] = browse
    last_day[roles["decoy_leaver"][0]] = days[50]

    for day in days:
        for u in users:
            if day > last_day[u]:
                continue
            plan = plans[u].get(day)
            plan(day) if plan else normal_day(u, day)

    g.write()
    ans = out / "answers"
    ans.mkdir(exist_ok=True)
    with open(ans / "insiders.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["dataset", "scenario", "details", "user", "start", "end"])
        for scen, u, s, e in sorted(insiders):
            name = f"r4.2-{scen}-{u}.csv"
            w.writerow(["synthetic-4.2", scen, name, u, fmt(s), fmt(e)])
            folder = ans / f"r4.2-{scen}"
            folder.mkdir(exist_ok=True)
            with open(folder / name, "w", newline="", encoding="utf-8") as g2:
                cw = csv.writer(g2, lineterminator="\n")
                for row in sorted(g.incident.get(u, []), key=lambda x: datetime.strptime(x[2], "%m/%d/%Y %H:%M:%S")):
                    cw.writerow(row)
    (ans / "decoys.json").write_text(json.dumps({k: v for k, v in roles.items() if k.startswith("decoy")}, indent=2) + "\n",
                                     encoding="utf-8", newline="\n")
    (out / "README.txt").write_text(
        "SYNTHETIC data in the CERT Insider Threat Test Dataset r4.2 format, generated by\n"
        "scripts/generate_cert_synthetic.py for development and tests. Not the real CERT data.\n", encoding="utf-8",
        newline="\n")
    return out


if __name__ == "__main__":
    print(f"wrote {main(sys.argv[1] if len(sys.argv) > 1 else None)}")
