import json
from pathlib import Path

from cybertrace.evaluation import kendall_tau, prf, run_and_evaluate, to_markdown

CASE = Path(__file__).parent / "fixtures/synthetic/case01"


def test_kendall_tau():
    assert kendall_tau([1, 2, 3, 4], {1: 0, 2: 1, 3: 2, 4: 3}) == 1.0
    assert kendall_tau([1, 2, 3, 4], {1: 3, 2: 2, 3: 1, 4: 0}) == -1.0
    assert kendall_tau([1, 2, 3], {1: 0, 2: 2, 3: 1}) == 0.333


def test_prf():
    m = prf({("a",), ("b",), ("x",)}, {("a",), ("b",), ("c",), ("d",)})
    assert (m["precision"], m["recall"]) == (0.667, 0.5)
    assert prf(set(), set())["recall"] == 1.0


def test_case01_scores():
    r = run_and_evaluate(CASE)
    assert r["links"]["f1"] == 1.0
    assert r["entity_recall"] == 1.0
    assert r["steps_matched"] == "12/12"
    assert r["timeline_kendall_tau"] == 1.0
    assert r["timeline_kendall_tau_naive_baseline"] < 0.8  # date-only rows at midnight break the order
    assert all(w["contains_true_time"] for w in r["date_only_windows"])
    assert r["traceability"]["rate"] == 1.0
    assert r["largest_cluster"] == {"events": 12, "files": 5}
    md = to_markdown(r)
    assert "n/a: none planted in this case, none raised" in md
    json.dumps(r, default=str)  # serialisable for --json


def test_scores_are_identical_across_runs():
    a, b = run_and_evaluate(CASE), run_and_evaluate(CASE)
    assert a["timeline_kendall_tau_naive_baseline"] == b["timeline_kendall_tau_naive_baseline"]
    assert a["timeline_kendall_tau"] == b["timeline_kendall_tau"]
