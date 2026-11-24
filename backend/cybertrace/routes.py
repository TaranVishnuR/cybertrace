"""FastAPI routes for Phase 1: case intake, evidence upload, integrity check, audit log.

Run from the backend folder:
    uvicorn cybertrace.routes:app --reload

NOTE: the NCRP intake is a MOCK of the portal's complaint data, since the real
portal has no public API. There is no real authentication yet: the officer ID
comes from the X-Officer-Id header so the audit log has an actor.
"""
from __future__ import annotations

import sqlite3
from contextlib import asynccontextmanager
from typing import Iterator

from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from . import custody, db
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


def officer(x_officer_id: str = Header(default="demo-officer")) -> str:
    return x_officer_id


class NCRPComplaint(BaseModel):
    """Mock of the complaint data the NCRP portal holds."""
    complaint_no: str = Field(..., examples=["NCRP-2026-000123"])
    category: str = Field(..., examples=["Online Financial Fraud"])
    complainant_name: str | None = None
    complainant_phone: str | None = None
    description: str | None = None
    incident_date: str | None = None


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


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
        return custody.verify_evidence(conn, evidence_id, actor)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="evidence not found") from exc


@app.get("/cases/{case_id}/audit")
def audit(case_id: str, conn: sqlite3.Connection = Depends(get_conn)) -> list[dict]:
    return db.list_audit(conn, case_id)
