# CyberTrace

**AI-assisted evidence correlation and incident reconstruction for cybercrime complaints.**

CyberTrace is a browser-extension tool for investigators. It works alongside a complaint portal
modelled on India's National Cyber Crime Reporting Portal (NCRP). For each complaint it reads the attached
evidence (chats, bank statements, e-mails, screenshots, organisation logs and Windows event logs). It keeps
every file under a SHA-256 chain of custody. It links the same phone numbers, UPI IDs, links and IP addresses
across files, rebuilds one clock-corrected timeline, and explains what happened. Every finding is cited to the
exact line it came from.

> **Mock portal, synthetic data.** The complaint portal in this repository is a clearly labelled mock built
> for the project. It is not, and must not be presented as, a government website. All demo evidence is
> synthetic. CyberTrace's findings are leads for an officer to review, not proof of guilt.

Final-year project, Kumaraguru School of Innovation, Kumaraguru College of Technology, Coimbatore.
Team: Taran Vishnu R (23BCS176), Sivarama Krishnan B (23BCS163), Subramanian S (23BCS168),
Thowthikan P R (23BCS181). Guide: Dr. V. Vanitha, Professor, Department of Information Technology.

## Quick start (Windows)

You need **Python 3.11**, **Google Chrome**, and, for screenshots, the
[Tesseract OCR program](https://github.com/UB-Mannheim/tesseract/wiki).

```powershell
powershell -ExecutionPolicy Bypass -File setup.ps1    # venv, packages, checks, tests, demo complaints
powershell -ExecutionPolicy Bypass -File run.ps1      # starts the server and opens the mock portal
```

Then load the extension once: open `chrome://extensions`, turn on **Developer mode**, click
**Load unpacked** and choose the `extension` folder. Open http://localhost:8000/portal, pick a MOCK complaint
and click the CyberTrace toolbar icon. [DEMO.md](DEMO.md) walks through all four demo complaints.

On Linux or macOS use `./setup.sh` and `./run.sh`.

If something doesn't work, run `python scripts/doctor.py` from `backend/` (inside the venv). It checks
Python, packages, Tesseract, the storage folder, port 8000 and the extension, and prints the fix for anything
missing.

## What it handles

| Complaint type | Evidence read | What CyberTrace reports |
|---|---|---|
| Phishing / UPI fraud | WhatsApp exports, bank statements (CSV, XLSX, PDF), `.eml` e-mails, chat screenshots (OCR) | The fraud chain step by step, total loss, payee UPI IDs for freeze requests, phishing links and numbers |
| Insider threat | Organisation activity logs (CERT format: logon, USB, file, e-mail, web) | Unusual behaviour against the person's own history, matched theft patterns, the days to look at |
| Ransomware | Windows Security, System and Sysmon logs (XML exports or `.evtx`) | Entry point, new admin accounts, defence evasion, shadow-copy deletion, encryption burst, ransom note |
| Cyberbullying | WhatsApp exports and screenshots (English, Hinglish, Devanagari) | Victim, offenders, threats, sexual or self-harm content, abuse after "please stop", pile-ons, doxxing |

## How it works

```mermaid
flowchart LR
  P[Mock complaint portal] --> X[Chrome side-panel extension]
  X -->|REST, localhost only| API[FastAPI backend]
  API --> C[Intake and custody<br/>read-only originals, SHA-256, audit log]
  C --> R[Readers<br/>chat, bank, e-mail, OCR, logs]
  R --> E[Entities<br/>phones, UPI IDs, links, IPs]
  E --> G[Evidence graph<br/>cross-file links]
  E --> T[Timeline<br/>clock offsets, conflicts, gaps]
  G --> PB[Playbooks<br/>fraud, insider, ransomware, bullying]
  T --> PB
  PB --> REP[Cited report and side panel]
```

| Folder | Contents |
|---|---|
| `backend/cybertrace/` | The pipeline: `custody.py` (intake, hashing), `adapters/` (one reader per evidence type), `entities.py`, `graph.py`, `reconstruct.py` (timeline), `playbooks/`, `report.py`, `routes.py` (API) |
| `backend/app/main.py` | Server entry point (`uvicorn app.main:app`) |
| `backend/scripts/` | Demo loader, `doctor.py`, synthetic-data generators and evaluation scripts |
| `backend/tests/` | Tests, plus the synthetic cases and their answer keys in `tests/fixtures/synthetic/` |
| `backend/results/` | Committed evaluation results |
| `extension/` | Chrome (Manifest V3) side-panel extension |
| `docs/`, `data/` | Dataset catalogue and register (datasets themselves are not in git) |

## Evidence handling

- Originals are stored read-only under a random name; analysis runs on a working copy whose hash is checked first.
- Every action (upload, check, parse, analysis) is written to an append-only audit log with the officer ID.
- Uploads are limited to known file types whose content matches the extension, and to 50 MB each.
- Damaged or hostile files are refused with a clear message. They never crash the server.
- The server listens on `127.0.0.1` only, so other computers cannot reach it, and it grants no cross-origin
  (CORS) access, so other websites open in the browser cannot read its data.
- Evidence text is always escaped in the report and the side panel, so it cannot run as code.

SHA-256 hashing matches what Section 63 of the Bharatiya Sakshya Adhiniyam, 2023 expects in the certificate
for electronic records. Read-only originals and the audit log follow the preservation guidance of ISO/IEC 27037.

## Evaluation

Every number below comes from a script in `backend/scripts/` and is committed in `backend/results/`.
Synthetic cases were written by the team alongside the rules, so their scores show the designed workflows
work. They do not measure real-world accuracy.

| Scenario | Data | CyberTrace | Simple baseline |
|---|---|---|---|
| UPI fraud | 13 synthetic cases | 12/12 verdicts correct; cross-file link recall 0.98; timeline order τ 1.0 | link recall 0.78; τ 0.72 |
| Insider threat v1 | CERT r4.2, 1,000 users, 32.8 M log rows (untuned) | recall 1.0 (70/70), precision 0.124, F1 0.221 | recall 0.643, precision 0.317, F1 0.425 |
| Insider threat v2 | CERT r5.2, 2,000 users, 67.6 M rows (held out) | recall 0.707, precision 0.106, F1 0.185 | recall 0.545, precision 0.189, F1 0.281 |
| Ransomware | 6 synthetic cases; 278 real attack logs (EVTX-ATTACK-SAMPLES) | 4/4 attacks, 0 false alarms; 0 false alarms on real logs | 1 false alarm on synthetic |
| Cyberbullying | 6 synthetic chats, 67 messages | offender precision 1.00, recall 1.00; message F1 0.97 | offender precision 0.60; message F1 0.84 |

The insider detector finds insiders that static rules miss (r4.2 job-hunting theft: 30/30 against 5/30).
But on both CERT releases it flags too many innocent users to beat the baseline on precision. The full
analysis, including why the redesign (v2) did not generalise, is in the evaluation chapter of the report.

Rerun everything from `backend/`:

```bash
python scripts/evaluate_suite.py          # UPI fraud suite, OCR robustness
python scripts/evaluate_ransomware.py
python scripts/evaluate_bullying.py
python scripts/evaluate_cert.py --synthetic
# Real CERT data (download separately, keep outside the repo). Long runs can resume after a restart:
python scripts/evaluate_cert.py --data E:/dataset/r5.2 --answers E:/dataset/answers --dataset 5.2 --checkpoint E:/dataset/r52.ckpt
python scripts/evaluate_cert.py --data E:/dataset/r4.2 --answers E:/dataset/answers --dataset 4.2
# Optional: set CYBERTRACE_EVTX_SAMPLES to a copy of EVTX-ATTACK-SAMPLES to run the 2 real-log tests (skipped otherwise)
python -m pytest -q                       # all tests
```

## Limitations

- No real complaints were used, for privacy reasons (DPDP Act, 2023); real-world accuracy is untested.
- CERT is itself a simulated organisation; the insider results test the method, not deployment.
- The abuse classifier covers English, Hinglish and Devanagari Hindi; implied threats and doxxing without abusive words are missed.
- Heavily compressed or blurred screenshots lose up to about a third of key details in OCR.
- There is no real login yet: the officer ID is a header, intended for a later integration with the portal's own accounts.

## Datasets

Public datasets are downloaded separately and never committed. See [docs/DATASET_CATALOG.md](docs/DATASET_CATALOG.md)
and record each download in `data/DATASET_REGISTER.csv`. The evaluation used the CMU SEI
[Insider Threat Test Dataset](https://doi.org/10.1184/R1/12841247) (releases r4.2 and r5.2 with their answer files) and
EVTX-ATTACK-SAMPLES (real Windows attack event logs).
