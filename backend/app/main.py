"""Entry point kept for `uvicorn app.main:app --reload` (see README).

All routes now live in cybertrace/routes.py. The old /api/evidence/upload route
is replaced by POST /cases/{case_id}/evidence (case-scoped, read-only original,
working copy, audit log). /health is served by cybertrace as before.
"""
from cybertrace.routes import app

__all__ = ["app"]
