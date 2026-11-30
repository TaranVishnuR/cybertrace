"""Scenario playbooks. Each module exposes NAME, VERSION, TITLE and run(events, timeline=, reference_utc=).

Playbooks: UPI / phishing fraud (Phase 4), insider threat (Phase 6a).
Ransomware and cyberbullying follow in Phase 6 with the same interface.
"""
from __future__ import annotations

from . import insider_threat, upi_fraud

PLAYBOOKS = (upi_fraud, insider_threat)


def run_all(events: list[dict], *, timeline: list[dict] | None = None,
            reference_utc: str | None = None, complaint: dict | None = None) -> list[dict]:
    return [pb.run(events, timeline=timeline, reference_utc=reference_utc, complaint=complaint) for pb in PLAYBOOKS]
