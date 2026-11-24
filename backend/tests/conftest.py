import pytest

from cybertrace import db
from cybertrace.settings import Settings, ensure_dirs


@pytest.fixture
def settings(tmp_path):
    s = Settings(data_dir=tmp_path / "data", max_upload_bytes=1024 * 1024)
    ensure_dirs(s)
    return s


@pytest.fixture
def conn(settings):
    c = db.connect(settings)
    db.init_db(c)
    yield c
    c.close()


@pytest.fixture
def case(conn):
    return db.create_case(
        conn,
        {"complaint_no": "NCRP-2026-000123", "category": "Online Financial Fraud",
         "complainant_name": "Test Victim"},
        actor="officer-1",
    )
