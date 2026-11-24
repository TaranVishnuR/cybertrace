# AI-Powered Multimodal Cybercrime Investigation & Digital Evidence Analysis

Starter scaffold for the KCT project.

## Scope
Primary: phishing/online fraud and insider-threat/potential data-exfiltration analysis.
Extensions: cyberbullying/online threats and ransomware incident reconstruction. Do not create or execute ransomware; use benign synthetic logs and forensic artifacts.

## Stack
React + Vite frontend; Python + FastAPI backend; PostgreSQL; Tesseract OCR; PyMuPDF; spaCy/regex; Python log parsers and reporting.

## Windows setup
1. Install Python 3.11+ and Node.js LTS.
2. `cd backend`
3. `py -3.11 -m venv .venv`
4. ` .\.venv\Scripts\Activate.ps1`
5. `pip install -r requirements.txt`
6. `uvicorn app.main:app --reload`
7. Open http://127.0.0.1:8000/docs

Initialize frontend when ready: `npm create vite@latest frontend -- --template react`

## Dataset policy
Raw datasets are not bundled. Use docs/DATASET_CATALOG.md, verify the exact release/licence, and download into data/raw/<scenario>/. Raw data is excluded from Git. Synthetic starter examples are included.

## Evidence handling
Preserve originals and process copies; record SHA-256; preserve original timestamps/time zones; never invent UTC; retain source references; automated flags are leads for human review, not proof of crime.
