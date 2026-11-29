"""The committed fixtures must match what the generator produces."""
import importlib.util
from pathlib import Path

from openpyxl import load_workbook

BACKEND = Path(__file__).resolve().parent.parent
FIXTURES = BACKEND / "tests/fixtures/synthetic/case01"


def _load_generator():
    spec = importlib.util.spec_from_file_location("gen", BACKEND / "scripts/generate_synthetic_case.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _xlsx_content(path: Path) -> list:
    wb = load_workbook(path, read_only=True)
    try:
        return [(ws.title, [tuple(r) for r in ws.iter_rows(values_only=True)]) for ws in wb.worksheets]
    finally:
        wb.close()


def test_fixtures_match_generator(tmp_path):
    _load_generator().main(str(tmp_path))
    names = sorted(p.name for p in FIXTURES.iterdir())
    assert sorted(p.name for p in tmp_path.iterdir()) == names
    for name in names:
        new, old = tmp_path / name, FIXTURES / name
        if name.endswith(".xlsx"):
            # The zip/XML bytes depend on which openpyxl and lxml versions are
            # installed, so compare sheet names and cell values instead.
            assert _xlsx_content(new) == _xlsx_content(old), name
        else:
            assert new.read_bytes() == old.read_bytes(), (
                f"{name} is out of date: run  python scripts/generate_synthetic_case.py")
