"""Optional check on REAL .evtx files (not committed: licence and size).

Set CYBERTRACE_EVTX_SAMPLES to a copy of github.com/sbousseaden/EVTX-ATTACK-SAMPLES
to run it; otherwise it is skipped.
"""
import os
from pathlib import Path

import pytest

from cybertrace.adapters import windows_events
from cybertrace.ransomware import analyse

ROOT = Path(os.environ.get("CYBERTRACE_EVTX_SAMPLES", "/nonexistent"))
pytestmark = pytest.mark.skipif(not ROOT.exists() or windows_events.unavailable_evtx() is not None,
                                reason="set CYBERTRACE_EVTX_SAMPLES and install python-evtx")


def stages(name: str) -> set[str]:
    path = next(ROOT.rglob(name))
    drafts = windows_events.parse(path)
    recs = [{"time": d.timestamp, "event_id": d.attributes["event_id"], "family": d.attributes["family"],
             "channel": d.attributes["channel"], "computer": d.attributes["computer"], "fields": d.attributes["fields"],
             "action": d.action, "ref": str(d.locator["record"])} for d in drafts]
    assert recs and all(r["time"].tzinfo for r in recs)
    return {s["stage"] for s in analyse(recs)["stages"] if s["matched"]}


@pytest.mark.parametrize("name,stage", [
    ("DE_1102_security_log_cleared.evtx", "defense_evasion"),
    ("DE_104_system_log_cleared.evtx", "defense_evasion"),
])
def test_real_recordings_trigger_their_stage(name, stage):
    assert stage in stages(name)
