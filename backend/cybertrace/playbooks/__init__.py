"""Scenario playbooks. Each module exposes NAME, VERSION, TITLE and run(events, timeline=, reference_utc=).

Phase 4 ships the UPI / phishing fraud playbook. Insider threat, ransomware and
cyberbullying playbooks are added in Phase 6 with the same interface.
"""
from __future__ import annotations

from . import upi_fraud

PLAYBOOKS = (upi_fraud,)


def run_all(events: list[dict], *, timeline: list[dict] | None = None,
            reference_utc: str | None = None) -> list[dict]:
    return [pb.run(events, timeline=timeline, reference_utc=reference_utc) for pb in PLAYBOOKS]
