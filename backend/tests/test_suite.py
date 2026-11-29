"""The generated suite: answer keys are consistent and the pipeline meets them."""
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest
from openpyxl import load_workbook

from cybertrace.adapters import screenshot
from cybertrace.suite import aggregate, evaluate_cases, to_markdown

BACKEND = Path(__file__).resolve().parent.parent
SUITE = BACKEND / "tests/fixtures/synthetic/suite"
CASES = sorted(p for p in SUITE.iterdir() if p.is_dir())
HAS_OCR = screenshot.unavailable() is None


def _gen():
    spec = importlib.util.spec_from_file_location("gen", BACKEND / "scripts/generate_case_suite.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_suite_fixtures_match_generator(tmp_path):
    _gen().main(str(tmp_path))
    for case in CASES:
        names = sorted(p.name for p in case.iterdir())
        assert sorted(p.name for p in (tmp_path / case.name).iterdir()) == names, case.name
        for name in names:
            new, old = tmp_path / case.name / name, case / name
            if name.endswith(".xlsx"):
                def cells(p):
                    wb = load_workbook(p, read_only=True)
                    try:
                        return [list(r) for ws in wb.worksheets for r in ws.iter_rows(values_only=True)]
                    finally:
                        wb.close()
                assert cells(new) == cells(old), (case.name, name)
            elif name.endswith((".png", ".pdf")):
                continue  # depend on installed fonts / library versions; their content is checked below
            else:
                assert new.read_bytes() == old.read_bytes(), (
                    f"{case.name}/{name} is out of date: run python scripts/generate_case_suite.py")


def test_answer_keys_are_consistent():
    for case in CASES:
        t = json.loads((case / "ground_truth.json").read_text(encoding="utf-8"))
        files = set(t["files"].values())
        assert files == {p.name for p in case.iterdir()} - {"ground_truth.json"}, case.name
        for e in t["key_entities"]:
            assert set(e["appears_in"]) <= files
        for s in t["story_steps"]:
            assert s["file"] in files
        for c in t["expected_conflicts"]:
            assert set(c["files"]) <= files
        assert set(t["ocr_files"]) <= files


@pytest.fixture(scope="module")
def results():
    cases = [c for c in CASES if HAS_OCR or not json.loads((c / "ground_truth.json").read_text())["ocr_files"]]
    if not HAS_OCR:
        import warnings
        warnings.warn(f"Tesseract not installed: {len(CASES) - len(cases)} suite cases with screenshots were NOT scored")
    return evaluate_cases(cases)


def test_suite_scores(results):
    agg = aggregate(results)
    assert agg["links"]["precision"] == 1.0 and agg["links"]["recall"] >= 0.95
    assert agg["links_without_normalisation"]["recall"] < agg["links"]["recall"]
    assert agg["kendall_tau_mean"] >= 0.95 and agg["kendall_tau_naive_mean"] < 0.85
    assert agg["windows"]["contain_true_time"] == agg["windows"]["count"]
    assert agg["conflicts"]["recall"] == 1.0 and agg["conflicts"]["precision"] == 1.0
    assert agg["gaps"]["recall"] == 1.0 and agg["gaps"]["precision"] == 1.0
    assert agg["playbook_cases"].get("FP", 0) == 0 and agg["playbook_cases"].get("FN", 0) == 0
    assert agg["playbook_payees"]["recall"] == 1.0
    assert agg["traceability"]["rate"] == 1.0
    md = to_markdown(results, agg, {"skipped": "test"})
    assert "not real-world accuracy" in md


def test_benign_cases_raise_no_alerts(results):
    for r in results:
        if r["playbook"] and not r["playbook"]["expected_match"]:
            assert not r["playbook"]["matched"], r["case"]
            assert r["conflicts"]["found"] == 0 and r["gaps"]["found"] == 0, r["case"]
