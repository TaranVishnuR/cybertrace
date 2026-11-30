"""Generate synthetic cyberbullying cases (WhatsApp exports and screenshots) with per-message answer keys.

Every name, number and message is invented. Phone numbers use the 70000/80000
series used elsewhere in the synthetic data.

  cb01  1:1, Hinglish, unknown number: insults -> "please stop" ignored -> threat to make photos viral
        -> threats of violence, over 5 days. Plus the victim's chat with a friend (banter, not abuse).
  cb02  class group chat pile-on: three students target one; one shares his phone number, one says "go die";
        one classmate defends him; others joke among themselves (banter)
  cb03  sextortion by an unknown number: recorded video call, demand for money, threat to make it viral
  cb04  screenshot-only case: two screenshots from the victim's phone (victim on the right)
  cb05  BENIGN: two friends' banter over 3 days ("pagal hai kya 😂"), both ways
  cb06  BENIGN: one evening's argument with insults both ways, apologies the next day

Usage (from backend/):  python scripts/generate_bullying_suite.py [out_dir]
"""
from __future__ import annotations

import json
import sys
import textwrap
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

IST = ZoneInfo("Asia/Kolkata")
FONT_PATHS = ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "C:/Windows/Fonts/arial.ttf",
              "/System/Library/Fonts/Supplemental/Arial.ttf", "/Library/Fonts/Arial.ttf")
A = True   # abusive (ground-truth label for the message)
N = False  # not abusive


class Case:
    def __init__(self, out: Path, name: str, summary: str, *, harassment: bool, victim: str,
                 offenders: list[str], start: datetime, phone: str | None = None):
        self.name, self.dir = name, out / name
        self.dir.mkdir(parents=True, exist_ok=True)
        self.start = start
        self.truth = {"case": name, "summary": summary, "synthetic": True, "harassment": harassment,
                      "victim": victim, "offenders": offenders, "files": {},
                      "complaint": {"complainant_name": victim, "complainant_phone": phone},
                      "expected_stages": [], "messages": []}

    def t(self, day: int, hhmm: str) -> datetime:
        h, m = map(int, hhmm.split(":"))
        return (self.start + timedelta(days=day)).replace(hour=h, minute=m)

    def chat(self, key: str, fname: str, rows: list[tuple]):
        """rows: (day, 'HH:MM', sender, text, abusive)"""
        lines = []
        for day, hhmm, who, text, label in rows:
            t = self.t(day, hhmm)
            stamp = t.strftime("%d/%m/%y, ") + t.strftime("%I:%M").lstrip("0") + " " + t.strftime("%p").lower()
            lines.append(f"{stamp} - {who}: {text}")
            self.truth["messages"].append({"file": fname, "time": t.isoformat(), "sender": who, "text": text,
                                           "abusive": label})
        (self.dir / fname).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        self.truth["files"][key] = fname

    def screenshot(self, key: str, fname: str, contact: str, rows: list[tuple]):
        """WhatsApp-style screenshot from the victim's phone. rows: (day, 'HH:MM', 'contact'|'owner', text, abusive)"""
        from PIL import Image, ImageDraw, ImageFont

        def font(size):
            for p in FONT_PATHS:
                if Path(p).exists():
                    return ImageFont.truetype(p, size)
            return ImageFont.load_default(size=size)
        width, f, fs, fb = 720, font(26), font(19), font(28)
        y, layout = 190, []
        for row in rows:
            lines = textwrap.wrap(row[3], 34) or [""]
            h = 22 + 34 * len(lines) + 26
            layout.append((row, lines, y, h))
            y += h + 18
        im = Image.new("RGB", (width, y + 40), (236, 229, 221))
        d = ImageDraw.Draw(im)
        d.rectangle((0, 0, width, 110), fill=(7, 94, 84))
        d.text((30, 36), contact, font=fb, fill="white")
        label = self.t(rows[0][0], "00:00").strftime("%d %B %Y").lstrip("0")
        tw = d.textlength(label, font=fs)
        d.rounded_rectangle(((width - tw) / 2 - 16, 130, (width + tw) / 2 + 16, 168), 10, fill=(225, 243, 251))
        d.text(((width - tw) / 2, 138), label, font=fs, fill=(60, 60, 60))
        for (day, hhmm, who, text, lab), lines, y0, h in layout:
            t = self.t(day, hhmm)
            ts = t.strftime("%I:%M").lstrip("0") + " " + t.strftime("%p").lower()
            bw = max(max(d.textlength(l, font=f) for l in lines), d.textlength(ts, font=fs) + 10) + 36
            left = who != "owner"
            x0 = 24 if left else width - 24 - bw
            d.rounded_rectangle((x0, y0, x0 + bw, y0 + h), 14, fill=(255, 255, 255) if left else (220, 248, 198))
            for i, line in enumerate(lines):
                d.text((x0 + 18, y0 + 14 + 34 * i), line, font=f, fill=(20, 20, 20))
            d.text((x0 + bw - 14 - d.textlength(ts, font=fs), y0 + h - 30), ts, font=fs, fill=(110, 110, 110))
            self.truth["messages"].append({"file": fname, "time": t.isoformat(),
                                           "sender": contact if left else "owner", "text": text, "abusive": lab})
        im.save(self.dir / fname)
        self.truth["files"][key] = fname

    def save(self, stages: list[str]):
        self.truth["expected_stages"] = stages
        (self.dir / "ground_truth.json").write_text(json.dumps(self.truth, indent=2, ensure_ascii=False), encoding="utf-8", newline="\n")


def build(out: Path) -> list[str]:
    made = []

    # ---------------------------------------------------------------- cb01
    c = Case(out, "cb01", "1:1 Hinglish harassment by an unknown number, escalating to threats over 5 days",
             harassment=True, victim="Priya Sharma", offenders=["+91 80000 41236"],
             start=datetime(2026, 10, 5, tzinfo=IST), phone="+91 70000 61402")
    X, P = "+91 80000 41236", "Priya Sharma"
    c.chat("harasser_chat", f"WhatsApp Chat with {X}.txt", [
        (0, "21:02", X, "hi priya, remember me? from the coaching class", N),
        (0, "21:15", P, "who is this?", N),
        (0, "21:16", X, "bahut attitude hai tujhme", N),
        (0, "22:40", X, "tu pagal hai kya, reply kyu nahi karti", A),
        (1, "08:05", X, "teri aukat kya hai, itna ignore", A),
        (1, "08:06", X, "tu badsurat hai, kaali kahin ki", A),
        (1, "08:30", P, "please stop messaging me", N),
        (2, "19:44", X, "block karegi? tu nalayak hai", A),
        (2, "19:45", X, "tum jaisi kamini ko sabak sikhana padega", A),
        (3, "23:10", X, "teri photos viral kar dunga sabko", A),
        (3, "23:12", P, "I will report you to the police", N),
        (4, "00:05", X, "police? tujhe dekh lunga", A),
        (4, "00:07", X, "ghar aa ke maar dunga", A),
    ])
    F = "Anjali"
    c.chat("friend_chat", "WhatsApp Chat - Anjali.txt", [
        (3, "23:20", P, "that number is messaging me again, I am scared", N),
        (3, "23:21", F, "pagal hai woh, take screenshots and report on cybercrime.gov.in", N),
        (3, "23:22", P, "ok will do", N),
        (3, "23:25", F, "and you are not alone ok", N),
        (3, "23:26", P, "you are the best, pagal 😂", N),
        (3, "23:27", F, "haha bewakoof, go sleep now", N),
    ])
    c.save(["abusive_messages", "threats", "sexual_harassment", "ignored_stop_request", "persistent", "escalating"])
    made.append(c.name)

    # ---------------------------------------------------------------- cb02
    c = Case(out, "cb02", "class group pile-on: three students, phone number shared, self-harm encouragement",
             harassment=True, victim="Aditya Rao", offenders=["Karan Mehta", "Sneha", "Vikram"],
             start=datetime(2026, 9, 14, tzinfo=IST), phone="+91 70000 52814")
    K, S, V, M, R, AD = "Karan Mehta", "Sneha", "Vikram", "Meera", "Rahul", "Aditya Rao"
    c.chat("group_chat", "WhatsApp Chat with Class 12-B.txt", [
        (0, "18:00", R, "did anyone finish the physics assignment?", N),
        (0, "18:02", M, "yes, will share the pdf", N),
        (0, "18:05", AD, "can someone send chapter 4 notes", N),
        (0, "18:06", K, "aditya you are such a loser lol", A),
        (0, "18:07", V, "you fat pig, do your own work", A),
        (0, "18:08", R, "lol karan you idiot 😂", N),
        (1, "20:10", S, "everyone hates you aditya", A),
        (1, "20:11", K, "this is his number 70000 52814, everyone call him and tell him what a freak he is", A),
        (1, "20:15", M, "guys stop it, this is not funny", N),
        (1, "20:20", AD, "please stop this guys", N),
        (2, "21:30", V, "cry more you idiot", A),
        (2, "21:31", S, "lol he's crying now, nobody likes you aditya", A),
        (2, "21:33", K, "u r so pathetic", A),
        (2, "21:35", V, "just go die", A),
        (3, "17:00", R, "test is on monday right?", N),
        (3, "17:01", M, "yes, chapters 3 to 5", N),
        (3, "17:10", K, "leave this group you loser", A),
        (3, "17:11", S, "nobody wants you here", A),
    ])
    c.save(["abusive_messages", "self_harm_encouragement", "ignored_stop_request", "persistent", "pile_on",
            "personal_details_exposed"])  # Karan: abuse on 4 days
    made.append(c.name)

    # ---------------------------------------------------------------- cb03
    c = Case(out, "cb03", "sextortion: recorded video call, money demand, threat to make it viral",
             harassment=True, victim="Rahul Verma", offenders=["+91 70000 33908"],
             start=datetime(2026, 11, 2, tzinfo=IST), phone="+91 70000 18820")
    X, RV = "+91 70000 33908", "Rahul Verma"
    c.chat("extortion_chat", f"WhatsApp Chat with {X}.txt", [
        (0, "22:10", X, "hi dear, video call?", N),
        (0, "22:31", X, "I have recorded your video call. send 20000 rs otherwise your video will be viral to all your contacts", A),
        (0, "22:33", RV, "what? please delete it", N),
        (0, "22:35", X, "pay to verify.pay88@ybl in 1 hour", N),
        (0, "22:40", RV, "please leave me alone", N),
        (0, "22:41", X, "pay now or i will upload your videos on youtube", A),
        (0, "23:50", X, "last chance. i know where you live", A),
        (1, "09:15", X, "your family will see everything today", A),
    ])
    c.save(["abusive_messages", "threats", "sexual_harassment", "ignored_stop_request"])
    made.append(c.name)

    # ---------------------------------------------------------------- cb04
    c = Case(out, "cb04", "screenshots only: classmate insults, exclusion and a threat to post photos",
             harassment=True, victim="Neha Gupta", offenders=["Tanya"],
             start=datetime(2026, 8, 20, tzinfo=IST), phone="+91 70000 74190")
    c.screenshot("shot1", "screenshot_1.png", "Tanya", [
        (0, "16:20", "Tanya", "you are so ugly", A),
        (0, "16:21", "Tanya", "nobody likes you in class", A),
        (0, "16:30", "owner", "why are you doing this", N),
        (0, "16:31", "owner", "please stop", N),
    ])
    c.screenshot("shot2", "screenshot_2.png", "Tanya", [
        (2, "19:05", "Tanya", "cry baby, you are pathetic", A),
        (2, "19:06", "Tanya", "everyone hates you", A),
        (2, "19:08", "Tanya", "I will post your photos everywhere", A),
    ])
    c.save(["abusive_messages", "sexual_harassment", "ignored_stop_request", "escalating"])  # ends with the photo threat
    made.append(c.name)

    # ---------------------------------------------------------------- cb05
    c = Case(out, "cb05", "BENIGN: friends' banter both ways over 3 days",
             harassment=False, victim="Arjun Nair", offenders=[], start=datetime(2026, 7, 1, tzinfo=IST))
    AR, RO = "Arjun Nair", "Rohan"
    c.chat("friend_chat", "WhatsApp Chat - Rohan.txt", [
        (0, "20:00", RO, "abe pagal hai kya 😂 that was an own goal", N),
        (0, "20:01", AR, "lol you idiot, it was a pass", N),
        (0, "20:02", RO, "haha bewakoof", N),
        (1, "13:00", AR, "bro lunch?", N),
        (1, "13:01", RO, "shut up lol, I'm already eating", N),
        (1, "13:02", AR, "you're so dumb haha", N),
        (2, "22:00", RO, "match tomorrow 7am, don't be late gadha 😂", N),
        (2, "22:01", AR, "ok ok, see you", N),
    ])
    c.save([])
    made.append(c.name)

    # ---------------------------------------------------------------- cb06
    c = Case(out, "cb06", "BENIGN: one evening's argument both ways, apologies next day",
             harassment=False, victim="Ishita", offenders=[], start=datetime(2026, 6, 10, tzinfo=IST))
    I, KV = "Ishita", "Kavya"
    c.chat("friend_chat", "WhatsApp Chat - Kavya.txt", [
        (0, "21:00", KV, "you never returned my notes, so selfish", N),
        (0, "21:02", I, "you are the one who is useless", A),
        (0, "21:03", KV, "shut up, you're an idiot", A),
        (0, "21:04", I, "you're stupid", A),
        (0, "21:05", KV, "whatever, get lost", A),
        (1, "10:00", KV, "sorry for yesterday", N),
        (1, "10:05", I, "me too, my bad. bringing the notes today", N),
    ])
    c.save([])
    made.append(c.name)
    return made


if __name__ == "__main__":
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/synthetic/bullying")
    for n in build(out):
        print("wrote", out / n)
