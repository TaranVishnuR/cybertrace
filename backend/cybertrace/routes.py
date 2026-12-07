"""FastAPI routes: case intake, evidence upload, integrity check, audit log,
ingestion (Phase 2) and a first analysis view.

Run from the backend folder:
    uvicorn cybertrace.routes:app --reload

NOTE: the NCRP intake is a MOCK of the portal's complaint data, since the real
portal has no public API. There is no real authentication yet: the officer ID
comes from the X-Officer-Id header so the audit log has an actor.
"""
from __future__ import annotations

import re
import sqlite3
from contextlib import asynccontextmanager
from typing import Iterator

from pathlib import Path

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, UploadFile
from fastapi import Response
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field


from . import case_service, custody, db, ingest
from .adapters import UnsupportedEvidence
from .settings import ensure_dirs, get_settings

settings = get_settings()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    ensure_dirs(settings)
    conn = db.connect(settings)
    db.init_db(conn)
    conn.close()
    yield


app = FastAPI(title="CyberTrace", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


def get_conn() -> Iterator[sqlite3.Connection]:
    conn = db.connect(settings)
    try:
        yield conn
    finally:
        conn.close()


OFFICER_ID_RE = re.compile(r"[A-Za-z0-9._@-]{1,64}")


def officer(x_officer_id: str = Header(default="demo-officer")) -> str:
    """The acting officer, written to the audit log. Restricted to a plain ID so the log stays readable."""
    if not OFFICER_ID_RE.fullmatch(x_officer_id):
        raise HTTPException(status_code=400, detail="X-Officer-Id must be 1-64 letters, digits or . _ @ -")
    return x_officer_id


class NCRPComplaint(BaseModel):
    """Mock of the complaint data the NCRP portal holds. Lengths are capped: this is untrusted input."""
    complaint_no: str = Field(..., min_length=1, max_length=64, examples=["NCRP-2026-000123"])
    category: str = Field(..., min_length=1, max_length=100, examples=["Online Financial Fraud"])
    complainant_name: str | None = Field(default=None, max_length=120)
    complainant_phone: str | None = Field(default=None, max_length=32)
    description: str | None = Field(default=None, max_length=5000)
    incident_date: str | None = Field(default=None, max_length=32)
    logs_end_date: str | None = Field(default=None, max_length=32,
                                      description="For organisation log exports: the last date the "
                                      "export covers (YYYY-MM-DD). Lets insider analysis see that a person left.")


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/cases")
def list_cases(conn: sqlite3.Connection = Depends(get_conn)) -> list[dict]:
    return db.list_cases(conn)


@app.post("/cases", status_code=201)
def create_case(
    complaint: NCRPComplaint,
    conn: sqlite3.Connection = Depends(get_conn),
    actor: str = Depends(officer),
) -> dict:
    try:
        return db.create_case(conn, complaint.model_dump(), actor)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/cases/{case_id}")
def get_case(case_id: str, conn: sqlite3.Connection = Depends(get_conn)) -> dict:
    case = db.get_case(conn, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="case not found")
    case["evidence"] = db.list_evidence(conn, case_id)
    return case


@app.post("/cases/{case_id}/evidence", status_code=201)
def upload_evidence(
    case_id: str,
    file: UploadFile = File(...),
    conn: sqlite3.Connection = Depends(get_conn),
    actor: str = Depends(officer),
) -> dict:
    try:
        return custody.store_upload(
            conn, settings, case_id=case_id, stream=file.file,
            original_name=file.filename or "upload", actor=actor,
        )
    except custody.UploadRejected as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/evidence/{evidence_id}/verify")
def verify(
    evidence_id: str,
    conn: sqlite3.Connection = Depends(get_conn),
    actor: str = Depends(officer),
) -> dict:
    try:
        return custody.verify_evidence(conn, settings, evidence_id, actor)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="evidence not found") from exc


@app.get("/cases/{case_id}/audit")
def audit(case_id: str, conn: sqlite3.Connection = Depends(get_conn)) -> list[dict]:
    return db.list_audit(conn, case_id)


@app.post("/evidence/{evidence_id}/ingest")
def ingest_evidence(
    evidence_id: str,
    conn: sqlite3.Connection = Depends(get_conn),
    actor: str = Depends(officer),
) -> dict:
    try:
        return ingest.ingest_evidence(conn, settings, evidence_id, actor)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="evidence not found") from exc
    except ingest.IntegrityError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except UnsupportedEvidence as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/cases/{case_id}/events")
def case_events(case_id: str, evidence_id: str | None = None,
                conn: sqlite3.Connection = Depends(get_conn)) -> list[dict]:
    if db.get_case(conn, case_id) is None:
        raise HTTPException(status_code=404, detail="case not found")
    return db.list_events(conn, case_id, evidence_id)


@app.get("/cases/{case_id}/analysis")
def case_analysis(case_id: str, conn: sqlite3.Connection = Depends(get_conn)) -> dict:
    """Clusters, cross-file links, the reconstructed timeline and playbook results.

    Links, clusters, inferred windows and playbook matches are leads for the officer to check, not proof.
    """
    try:
        return case_service.public_analysis(case_service.analyse_case(conn, settings, case_id))
    except case_service.CaseNotFound as exc:
        raise HTTPException(status_code=404, detail="case not found") from exc


@app.get("/cases/{case_id}/graph")
def case_graph(case_id: str, conn: sqlite3.Connection = Depends(get_conn)) -> dict:
    """Evidence graph in Cytoscape.js format, for the extension / dashboard."""
    try:
        return case_service.analyse_case(conn, settings, case_id)["graph_cytoscape"]
    except case_service.CaseNotFound as exc:
        raise HTTPException(status_code=404, detail="case not found") from exc


@app.post("/cases/{case_id}/playbooks/run")
def run_playbooks(case_id: str, conn: sqlite3.Connection = Depends(get_conn),
                  actor: str = Depends(officer)) -> list[dict]:
    """Run scenario playbooks, tag matched events and record the run in the audit log."""
    try:
        return case_service.run_playbooks(conn, settings, case_id, actor)
    except case_service.CaseNotFound as exc:
        raise HTTPException(status_code=404, detail="case not found") from exc


@app.get("/cases/{case_id}/report", response_class=HTMLResponse)
def case_report(case_id: str, conn: sqlite3.Connection = Depends(get_conn),
                x_officer_id: str | None = Header(default=None),
                officer_q: str | None = Query(default=None, alias="officer")) -> HTMLResponse:
    """Printable HTML report. The officer can be given as ?officer= when opened from a link."""
    actor = x_officer_id or officer_q or "demo-officer"
    try:
        return HTMLResponse(case_service.generate_report(conn, settings, case_id, actor))
    except case_service.CaseNotFound as exc:
        raise HTTPException(status_code=404, detail="case not found") from exc


PORTAL_HTML = Path(__file__).with_name("static") / "portal.html"


@app.get("/portal", response_class=HTMLResponse, include_in_schema=False)
def portal() -> HTMLResponse:
    """MOCK complaint portal for the demo (not a government website)."""
    return HTMLResponse(PORTAL_HTML.read_text(encoding="utf-8"))


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    return Response(status_code=204)
