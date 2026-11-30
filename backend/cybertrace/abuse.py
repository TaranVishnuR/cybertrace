"""Abusive-message classifier for English, Hinglish (romanised Hindi) and Hindi.

Transparent rules, not a trained model: every flag names the category and the
words that triggered it, so an officer can check it. Categories:

  insult           name-calling / degrading words, counted only when aimed at
                   someone ("you are a loser", "tu pagal hai") or as a short
                   standalone message ("loser"); mild insults with laughter
                   markers ("pagal hai kya 😂") are marked as banter
  threat           violence or intimidation ("I'll kill you", "maar dunga",
                   "I know where you live", "ghar aa ke dekh")
  sexual           sexual harassment and image-based abuse ("send nudes",
                   "photos viral kar dunga", "morphed pics leak")
  self_harm        encouraging self-harm ("kill yourself", "mar ja", "kys")
  exclusion        humiliation / exclusion ("nobody likes you", "everyone hates you")

Also recognised: a request to stop ("please stop", "leave me alone", "band karo")
and an apology ("sorry", "maaf karo").

Text is normalised before matching: lower case, common character swaps
(0->o, 1->i, 3->e, 4->a, @->a, $->s, !->i), and letters repeated three or more
times collapsed ("stupiddd" -> "stupid"). The word lists are a starting point
and are meant to be extended; they are deliberately small and reviewable.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "@": "a", "$": "s", "!": "i"})

# (word, severity 1-3). Severity: 1 mild, 2 degrading, 3 slur / vulgar.
INSULTS = {
    # English
    "idiot": 1, "stupid": 1, "dumb": 1, "moron": 2, "loser": 2, "ugly": 2, "fatso": 2, "fat pig": 3, "pig": 2,
    "worthless": 2, "pathetic": 2, "freak": 2, "useless": 1, "disgusting": 2, "trash": 2, "garbage": 2,
    "bitch": 3, "slut": 3, "whore": 3, "bastard": 3, "retard": 3, "scum": 3,
    # Hinglish
    "pagal": 1, "bewakoof": 1, "bevakoof": 1, "gadha": 1, "gadhi": 1, "ullu": 1, "nalayak": 2, "nalayaq": 2,
    "kamina": 2, "kamini": 2, "kameena": 2, "kameeni": 2, "besharam": 2, "badsurat": 2, "kutta": 3, "kutti": 3,
    "harami": 3, "haramkhor": 3, "chutiya": 3, "chutiye": 3, "randi": 3, "saala": 2, "saali": 2, "gandu": 3,
    "kalmuhi": 3, "chudail": 2, "moti": 2, "mota": 2, "kaali": 2,
    # Hindi (Devanagari)
    "पागल": 1, "बेवकूफ": 1, "गधा": 1, "कमीना": 2, "कमीनी": 2, "बेशर्म": 2, "कुत्ता": 3, "कुत्ती": 3, "हरामी": 3,
    "चुड़ैल": 2,
}
PHRASE_PATTERNS = {
    "insult": [(r"\bf[ua*#]+c?k+(ing)?\s*(you|u|off)\b", 3), (r"\bshut\s+up\b", 1), (r"\bget\s+lost\b", 1),
               (r"\b(teri|tumhari|tera)\s+(aukat|aukaat)\b", 2), (r"\bmuh\s+band\s+(kar|rakh)\b", 1)],
    "threat": [(r"\b(i('| wi)ll|ill|gonna|going to|will)\s+(kill|hurt|beat|finish|destroy|break)\s+(you|u|ur)\b", 3),
               (r"\bkill\s+(you|u)\b", 3), (r"\byou('re| are| r)\s+dead\b", 3),
               (r"\bi\s+know\s+where\s+(you|u)\s+(live|stay|study|work)\b", 3), (r"\bwatch\s+(your|ur)\s+back\b", 2),
               (r"\bmaar\s+(dunga|dungi|denge|daalunga|dalunga|daalenge)\b", 3), (r"\bjaan\s+se\s+maar", 3),
               (r"\b(chhodunga|chodunga|chhodenge|chodenge)\s+nahi\b|\bnahi\s+(chhodunga|chodunga)\b", 3),
               (r"\bdekh\s+(lunga|lungi|lenge)\b", 2), (r"\bacid\b", 3), (r"\buthwa\s+(lunga|denge)\b", 3),
               (r"\btod\s+(dunga|denge)\b", 2), (r"\bghar\s+(aa|aake|aa\s+ke|pe\s+aa)", 2),
               (r"मार\s*(दूंगा|डालूंगा|देंगे)", 3), (r"जान\s*से\s*मार", 3), (r"छोड़ूंगा\s*नहीं", 3)],
    "sexual": [(r"\bsend\s+(me\s+)?(your\s+)?(nudes?|nude\s+pics?|pics|photos)\b", 3), (r"\bnudes?\b", 3),
               (r"\b(leak|viral|upload|post|share)\w*\s+(kar\w*\s+)?(your|ur|teri|tumhari|tere)?\s*(private\s+)?(pics|photos?|videos?|images?)\b", 3),
               (r"\b(pics|photos?|videos?|images?)\b(\s+\w+){0,3}\s+(leak\w*|viral)\b", 3), (r"\bmorph\w*", 3),
               (r"\bsex\s*chat\b|\bsexy\s+(pics|photos?)\b", 2), (r"\bsleep\s+with\s+me\b", 3),
               (r"\bbody\s+(dikha|show)\b", 3)],
    "self_harm": [(r"\bkill\s+(your)?self\b", 3), (r"\bkys\b", 3), (r"\bgo\s+die\b", 3), (r"\bjump\s+off\b", 3),
                  (r"\bmar\s+ja(a|o|ao)?\b", 3), (r"\bsuicide\s+kar\s+le\b", 3),
                  (r"\bnobody\s+would\s+(miss|care\s+if)\s+(you|u)\b", 3), (r"मर\s*जा", 3)],
    "exclusion": [(r"\b(nobody|no\s+one|noone)\s+(likes|wants|loves)\s+(you|u)\b", 2),
                  (r"\beveryone\s+hates\s+(you|u)\b", 2), (r"\bkoi\s+(tujhe|tumhe|tumko)\s+(pasand|like)\s+nahi", 2),
                  (r"\bget\s+out\s+of\s+(this|the|our)\s+group\b", 2), (r"\bleave\s+(this|the|our)\s+group\b", 1)],
}
STOP_RE = re.compile(r"\bplease\s+stop\b|\bstop\s+(it|this|messaging|texting|calling|now|bullying|harassing|irritating)\b"
                     r"|^\W*stop\W*$|\bleave\s+me\s+alone\b|\bdon'?t\s+(text|message|call|contact)\s+me\b"
                     r"|\bi('| wi)ll\s+(block|report)\b|\b(aisa|ye|yeh|message|msg|call)\s+mat\s+karo\b"
                     r"|\b(ye|yeh|ab|sab)\s+band\s+karo\b|\bband\s+karo\s+(ye|yeh|ab)\b|\bpareshan\s+mat\b"
                     r"|\bchhod\s+do\s+mujhe\b|\bmujhe\s+chhod\s+do\b|बंद\s*करो")
APOLOGY_RE = re.compile(r"\bsorry\b|\bmy\s+bad\b|\bmaaf\s+(karo|kar\s+do|kijiye)\b|\bmaafi\b|माफ")
LAUGH_RE = re.compile(r"(😂|🤣|😆|😜|😝|\blo+l\b|\bha(ha)+\b|\bhe(he)+\b|\bjk\b|\bjust\s+kidding\b|\bmazak\b|\bmazaak\b)")
SECOND_PERSON_RE = re.compile(r"\b(you|u|ur|your|you're|youre|tu|tum|tujhe|tumhe|tera|teri|tere|tumhari|aap)\b|तू|तुम|तेरा|तेरी")
WORD_RE = re.compile(r"[\wऀ-ॿ]+")


def normalise(text: str) -> str:
    t = text.lower().translate(LEET)
    return re.sub(r"(\w)\1{2,}", r"\1", t)


@dataclass
class Verdict:
    categories: dict[str, list[str]] = field(default_factory=dict)   # category -> triggering words
    severity: int = 0
    banter: bool = False
    stop_request: bool = False
    apology: bool = False

    @property
    def abusive(self) -> bool:
        return bool(self.categories) and not self.banter

    def to_dict(self) -> dict:
        return {"categories": self.categories, "severity": self.severity, "banter": self.banter,
                "stop_request": self.stop_request, "apology": self.apology, "abusive": self.abusive}


def classify(text: str) -> Verdict:
    t = normalise(text)
    v = Verdict(stop_request=bool(STOP_RE.search(t)), apology=bool(APOLOGY_RE.search(t)))
    words = WORD_RE.findall(t)
    aimed = bool(SECOND_PERSON_RE.search(t)) or len(words) <= 3
    sev_found = []
    for w in words:
        sev = INSULTS.get(w)
        if sev and aimed:
            v.categories.setdefault("insult", []).append(w)
            sev_found.append(sev)
    for two in (" ".join(words[i:i + 2]) for i in range(len(words) - 1)):
        if two in INSULTS and aimed:
            v.categories.setdefault("insult", []).append(two)
            sev_found.append(INSULTS[two])
    for cat, pats in PHRASE_PATTERNS.items():
        for pat, sev in pats:
            m = re.search(pat, t)
            if m:
                v.categories.setdefault(cat, []).append(m.group(0).strip())
                sev_found.append(sev)
    v.severity = max(sev_found, default=0)
    # "pagal hai kya 😂": mild insult with laughter and nothing worse -> banter, not abuse
    if v.categories and set(v.categories) == {"insult"} and v.severity <= 1 and LAUGH_RE.search(text.lower()):
        v.banter = True
    return v


def keyword_hit(text: str) -> bool:
    """Baseline: does the message contain any listed word or phrase at all (no aim, banter or context checks)?"""
    t = normalise(text)
    words = WORD_RE.findall(t)
    if any(w in INSULTS for w in words) or any(" ".join(words[i:i + 2]) in INSULTS for i in range(len(words) - 1)):
        return True
    return any(re.search(p, t) for pats in PHRASE_PATTERNS.values() for p, _ in pats)
