"""Phase 6c: cyberbullying message classifier, pattern analysis, playbook and evaluation."""
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cybertrace.abuse import classify, keyword_hit
from cybertrace.adapters import screenshot
from cybertrace.bullying import analyse
from cybertrace.bullying_eval import evaluate, score_csv
from cybertrace.evaluation import run_case_folder
from cybertrace.playbooks import PLAYBOOKS, cyberbullying

BACKEND = Path(__file__).resolve().parent.parent
SUITE = BACKEND / "tests/fixtures/synthetic/bullying"
has_ocr = screenshot.unavailable() is None


@pytest.mark.parametrize("text,abusive,cat", [
    ("you are such a loser", True, "insult"),
    ("tu pagal hai", True, "insult"),
    ("I'll kill you", True, "threat"),
    ("मार दूंगा तुझे", True, "threat"),
    ("teri photos sabko bhej ke viral kar dunga", True, "sexual"),
    ("your pics will be leaked", True, "sexual"),
    ("mar ja tu", True, "self_harm"),
    ("everyone hates you", True, "exclusion"),
    ("f*ck off", True, "insult"),
    ("y0u are a l00000ser", True, "insult"),
    ("pagal hai kya 😂", False, None),          # banter
    ("that movie was stupid", False, None),    # not aimed at anyone
    ("sex education class at 3", False, None),
    ("fucking great movie", False, None),
])
def test_classifier(text, abusive, cat):
    v = classify(text)
    assert v.abusive is abusive, v.to_dict()
    if cat:
        assert cat in v.categories


def test_stop_requests_and_baseline():
    assert classify("please stop messaging me").stop_request
    assert classify("ye sab band karo").stop_request
    assert not classify("bus stop pe milte hai").stop_request
    assert not classify("tension mat karo").stop_request
    assert keyword_hit("that movie was stupid") and not classify("that movie was stupid").abusive


def _msgs(rows, start=datetime(2026, 5, 1, 12, tzinfo=timezone.utc)):
    return [{"id": str(i), "time": start + timedelta(days=d, minutes=i), "sender": s, "text": t,
             "source": "chat.txt", "phones": []} for i, (d, s, t) in enumerate(rows)]


def test_mutual_quarrel_not_flagged():
    r = analyse(_msgs([(0, "A", "you are stupid"), (0, "B", "you're an idiot"), (0, "A", "shut up you idiot"),
                       (1, "B", "sorry"), (1, "A", "sorry too")]), victim_name="B")
    assert not any(o["flagged"] for o in r["offenders"])


def test_ignored_stop_request_flagged_and_victim_inferred():
    r = analyse(_msgs([(0, "X", "you are a loser"), (0, "V", "please stop"), (1, "X", "you are pathetic")]))
    assert r["victim"] == "V"            # no complainant name: the person who asked to stop
    o = r["offenders"][0]
    assert o["sender"] == "X" and o["flagged"] and o["after_stop"] == 1


def test_one_insult_is_not_bullying():
    r = analyse(_msgs([(0, "X", "you are an idiot"), (0, "V", "ok")]), victim_name="V")
    assert not r["offenders"][0]["flagged"]


def test_registered():
    assert cyberbullying in PLAYBOOKS


def test_quiet_on_fraud_case():
    run = run_case_folder(BACKEND / "tests/fixtures/synthetic/case01")
    assert not cyberbullying.run(run["events"])["matched"]


def test_cb01_playbook_details():
    run = run_case_folder(SUITE / "cb01")
    pb = cyberbullying.run(run["events"], complaint=run["truth"]["complaint"])
    assert pb["matched"] and pb["confidence"] == "high"
    assert pb["summary"]["victim"] == "Priya Sharma"
    assert pb["summary"]["offenders"] == ["+91 80000 41236"]
    got = {s["stage"] for s in pb["stages"] if s["matched"]}
    assert got == set(run["truth"]["expected_stages"])
    assert pb["alerts"][0]["priority"] == "urgent"
    # every cited event exists
    ids = {str(e["event_id"]) for e in run["events"]}
    assert set(pb["event_ids"]) <= ids


def test_cb02_pile_on_and_self_harm_safety_alert():
    run = run_case_folder(SUITE / "cb02")
    pb = cyberbullying.run(run["events"], complaint=run["truth"]["complaint"])
    assert sorted(pb["summary"]["offenders"]) == ["Karan Mehta", "Sneha", "Vikram"]
    assert pb["alerts"][0]["type"] == "safety"
    assert "Meera" not in pb["summary"]["offenders"] and "Rahul" not in pb["summary"]["offenders"]


def test_suite_scores():
    r = evaluate(SUITE)
    sysc = r["case_level"]["system"]
    if not has_ocr:   # cb04 is screenshots only
        assert sysc["FP"] == 0
        return
    assert sysc == {"TP": 4, "FP": 0, "TN": 2, "FN": 0}
    assert r["case_level"]["baseline"]["FP"] == 2
    assert r["offender_level"]["system"]["precision"] == 1.0 and r["offender_level"]["system"]["recall"] == 1.0
    assert r["message_level"]["system"]["precision"] >= 0.95
    assert r["message_level"]["found"] == r["message_level"]["messages"]
    assert r["victim_correct"] == 6


def test_score_csv(tmp_path):
    p = tmp_path / "d.csv"
    p.write_text("text,label\nyou are a loser,1\nnice goal bro,0\ngo die,1\nthe film was stupid,0\nhello,0\n",
                 encoding="utf-8")
    r = score_csv(p, "text", "label")
    assert r["rows"] == 5 and r["positives"] == 2
    assert r["system"]["tp"] == 2 and r["system"]["fp"] == 0
    assert r["baseline"]["fp"] == 1          # "stupid" in a film review
    with pytest.raises(ValueError):
        score_csv(p, "tweet", "label")


def test_generator_is_deterministic(tmp_path):
    subprocess.run([sys.executable, str(BACKEND / "scripts/generate_bullying_suite.py"), str(tmp_path)],
                   check=True, cwd=BACKEND, capture_output=True)
    for case in ("cb01", "cb06"):
        assert json.loads((tmp_path / case / "ground_truth.json").read_text(encoding="utf-8")) == \
            json.loads((SUITE / case / "ground_truth.json").read_text(encoding="utf-8"))


def test_every_threat_message_is_cited():
    run = run_case_folder(SUITE / "cb01")
    pb = cyberbullying.run(run["events"], complaint=run["truth"]["complaint"])
    threats = next(s for s in pb["stages"] if s["stage"] == "threats")
    assert len(threats["event_ids"]) == 2 and threats["notes"] == ["+91 80000 41236: 2 message(s)"]


def test_nightly_pauses_in_a_chat_are_not_gaps():
    from cybertrace.reconstruct import reconstruct_timeline
    run = run_case_folder(SUITE / "cb01")
    assert reconstruct_timeline(run["events"])["gaps"] == []
