# CyberTrace demo: mock portal + browser extension

Everything here uses **synthetic data**. The portal is a **mock** built for this
project; it is not, and must not be presented as, a government website.

## 1. Start the backend

On Windows, from the repository folder:

```powershell
powershell -ExecutionPolicy Bypass -File setup.ps1   # once: venv, packages, checks, tests, demo complaints
powershell -ExecutionPolicy Bypass -File run.ps1     # starts the server and opens the portal
```

(Linux/macOS: `./setup.sh`, then `./run.sh`.) Setup loads MOCK-2026-0001 (UPI fraud), -0002 (insider threat),
-0003 (ransomware) and -0004 (cyberbullying). To start the demo again from clean data, run
`setup.ps1 -ResetDemo`.

Check: http://localhost:8000/health shows `{"status": "ok"}`. If not, run `python scripts/doctor.py` in `backend/`.

## 2. Load the extension in Chrome (once)

1. Open `chrome://extensions`.
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and choose the `extension/` folder.
4. Pin **CyberTrace (student demo)** from the puzzle-piece menu.

Requires Chrome 114 or later (side panel support).

## 3. Run the demo

1. Open http://localhost:8000/portal and click **MOCK-2026-0001**.
2. Click the CyberTrace icon. The side panel opens and shows the complaint.
3. **1 · Process**: parses the five files (hash re-checked first; every step audited).
4. **2 · Analyse**: runs the UPI fraud playbook and shows:
   - *Summary*: verdict, Rs 74,999 lost, freeze requests with UPI references, phishing domain, fraud number,
     and the 8-step chain. "Show source" opens the exact line or row behind each item.
   - *Timeline*: key events, with the bank debits placed in inferred windows (e.g. 19:15–19:22).
   - *Graph*: files and shared identifiers; click a dot to see its source.
   - *Evidence*: per-file integrity check.
5. **3 · Report**: opens the printable report in a new tab (Ctrl+P → Save as PDF).

Then open **MOCK-2026-0002** (insider threat) and repeat Process → Analyse → Report. The Summary shows the
flagged employee, the matched scenario pattern (after-hours work + new USB use + leak-site upload) and every
dated reason, each with "Show source" to the exact log row. The Graph tab explains that one person's logs
have no cross-file identifiers; that analysis lives in Summary and Timeline.

Then open **MOCK-2026-0003** (ransomware, a file server's Windows event logs). The Summary rebuilds the attack:
140 guessed passwords from 198.51.100.23 → logon as `backup` → new admin `svc_helpdesk` → shadow copies deleted →
320 files renamed to `*.krypt9` in 5 minutes → ransom note in 9 folders → logs cleared. Actions: isolate FS01, block
the address, disable the accounts, restore from backups taken before 22:31 IST.

To reset: stop the server and delete `backend/storage/`.

## Talking points

- Evidence is hashed on upload, originals are read-only, and every action is in the audit log.
- Every finding links back to its file, line/row and SHA-256.
- Inferred times, links and playbook matches are labelled as leads, not proof.
- OTPs are masked in the panel and the report.
- Insider threat: each employee is compared with their own history, so a habitual late worker is not flagged
  but a sudden change is. Scored on the CERT r4.2 dataset's answer key (`python scripts/evaluate_cert.py`).
- Ransomware: encryption is recognised by its signature (original file name + one new extension, hundreds of
  files in minutes), so a backup job writing 400 .bak files is not an alarm (`python scripts/evaluate_ransomware.py`).
- Measured result on case01: timeline order Kendall τ 1.0 vs 0.576 for the naive baseline
  (`python scripts/evaluate_case.py`).

Then open **MOCK-2026-0004** (cyberbullying, two WhatsApp exports from the victim's phone). The Summary names the
victim and the unknown number harassing her, and shows that the abuse went on for 5 days, continued after she asked
it to stop, and escalated to threats and a threat to make her photos viral. Her friend's chat ("pagal 😂") is
recognised as banter, not abuse. Each step links to the exact message lines.
