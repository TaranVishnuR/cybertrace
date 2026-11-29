"""Adapter registry: picks the right parser for an evidence file by extension and content."""
from __future__ import annotations

from pathlib import Path
from types import ModuleType

from . import bank_statement, email_eml, whatsapp
from .common import DraftEvent, UnsupportedEvidence, read_text

__all__ = ["DraftEvent", "UnsupportedEvidence", "select_adapter"]


def select_adapter(path: Path, original_name: str) -> ModuleType:
    """Return the adapter module for this file, or raise UnsupportedEvidence."""
    path = Path(path)
    ext = Path(original_name).suffix.lower() or path.suffix.lower()
    if ext == ".eml":
        if email_eml.sniff(path.read_bytes()[:4096]):
            return email_eml
        raise UnsupportedEvidence("file has a .eml name but no e-mail headers")
    if ext == ".txt":
        text, _ = read_text(path)
        if whatsapp.sniff(text):
            return whatsapp
        raise UnsupportedEvidence("text file is not a recognised WhatsApp chat export")
    if ext in (".csv", ".xlsx"):
        if bank_statement.sniff(path):
            return bank_statement
        raise UnsupportedEvidence("no statement header (date + debit/credit/amount columns) found")
    raise UnsupportedEvidence(f"no parser for {ext} files yet")
