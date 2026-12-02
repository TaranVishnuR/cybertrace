"""Check that this computer is ready to run CyberTrace, and say how to fix anything that is not.

Usage (from backend/, ideally with the virtual environment active):
    python scripts/doctor.py

Exit code 0 = ready (warnings are optional extras), 1 = something required is missing.
Plain ASCII output so it prints correctly in any Windows console.
"""
from __future__ import annotations

import importlib
import os
import platform
import socket
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
REPO = BACKEND.parent
sys.path.insert(0, str(BACKEND))

results: list[tuple[str, str, str]] = []   # (status, check, detail/fix)


def ok(check, detail=""):
    results.append(("OK", check, detail))


def warn(check, fix):
    results.append(("WARN", check, fix))


def fail(check, fix):
    results.append(("FAIL", check, fix))


def check_python():
    v = sys.version_info
    if v < (3, 10):
        fail("Python version", f"found {platform.python_version()}; install Python 3.11 (3.10 is the minimum)")
    else:
        ok("Python version", platform.python_version())
    if sys.prefix == getattr(sys, "base_prefix", sys.prefix):
        warn("Virtual environment", "not inside a venv; run setup (setup.ps1 / setup.sh) or activate backend/.venv")
    else:
        ok("Virtual environment", sys.prefix)


REQUIRED = [("fastapi", "fastapi"), ("uvicorn", "uvicorn[standard]"), ("multipart", "python-multipart"),
            ("pydantic", "pydantic"), ("dateutil", "python-dateutil"), ("networkx", "networkx"),
            ("openpyxl", "openpyxl"), ("pdfplumber", "pdfplumber"), ("pytesseract", "pytesseract"),
            ("PIL", "pillow")]
OPTIONAL = [("Evtx", "python-evtx", "needed only for binary .evtx files (XML exports work without it)"),
            ("pytest", "pytest", "needed to run the tests"), ("httpx", "httpx", "needed for the API tests"),
            ("reportlab", "reportlab", "needed to regenerate the synthetic PDF statements")]


def check_packages():
    missing = []
    for mod, pkg in REQUIRED:
        try:
            importlib.import_module(mod)
        except ImportError:
            if mod == "multipart":
                try:
                    importlib.import_module("python_multipart")
                    continue
                except ImportError:
                    pass
            missing.append(pkg)
    if missing:
        fail("Required packages", f"missing {', '.join(missing)}; run: pip install -r requirements.txt")
    else:
        ok("Required packages", f"{len(REQUIRED)} installed")
    for mod, pkg, why in OPTIONAL:
        try:
            importlib.import_module(mod)
        except ImportError:
            warn(f"Package {pkg}", f"not installed ({why}); run: pip install -r requirements.txt")


def check_timezone():
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo("Asia/Kolkata")
        ok("Time-zone data", "Asia/Kolkata available")
    except Exception:
        fail("Time-zone data", "zoneinfo cannot find Asia/Kolkata; run: pip install tzdata")


def check_tesseract():
    try:
        from cybertrace.adapters import screenshot
    except Exception as exc:  # pragma: no cover - only when the package itself is broken
        fail("Tesseract OCR", f"could not load the screenshot reader ({exc})")
        return
    problem = screenshot.unavailable()
    if not problem:
        try:
            ver = str(screenshot._tesseract().get_tesseract_version())
        except Exception:
            ver = "found"
        ok("Tesseract OCR", f"version {ver}")
        return
    hint = ""
    common = Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe")
    if os.name == "nt" and common.exists() and not os.environ.get("CYBERTRACE_TESSERACT_CMD"):
        hint = (f' Tesseract is installed at {common}; run:  setx CYBERTRACE_TESSERACT_CMD "{common}"'
                " and open a new terminal.")
    elif os.name == "nt":
        hint = " Install it from https://github.com/UB-Mannheim/tesseract/wiki, then set CYBERTRACE_TESSERACT_CMD."
    else:
        hint = " Install it with your package manager (e.g. sudo apt install tesseract-ocr)."
    warn("Tesseract OCR", f"{problem}. Screenshots cannot be read until this is fixed.{hint}")


def check_storage():
    try:
        from cybertrace.settings import ensure_dirs, get_settings
        s = get_settings()
        ensure_dirs(s)
        probe = s.data_dir / ".doctor_write_test"
        probe.write_text("ok")
        probe.unlink()
        ok("Storage folder", str(s.data_dir))
        return s
    except Exception as exc:
        fail("Storage folder", f"cannot write to the data folder ({exc}); set CYBERTRACE_DATA_DIR to a writable folder")
        return None


def check_demo(settings):
    if settings is None or not settings.db_path.exists():
        warn("Demo complaints", "not loaded yet; run: python scripts/load_demo_case.py")
        return
    try:
        from cybertrace import db
        conn = db.connect(settings)
        nos = {c.get("ncrp_complaint_no") or c.get("complaint_no") for c in db.list_cases(conn)}
        conn.close()
        demo = sorted(n for n in nos if n and n.startswith("MOCK-"))
        if len(demo) >= 4:
            ok("Demo complaints", ", ".join(demo))
        else:
            warn("Demo complaints", f"{len(demo)} of 4 loaded; run: python scripts/load_demo_case.py")
    except Exception as exc:
        warn("Demo complaints", f"could not read the database ({exc})")


def check_port(port=8000):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        in_use = s.connect_ex(("127.0.0.1", port)) == 0
    if not in_use:
        ok(f"Port {port}", "free")
        return
    try:
        from urllib.request import urlopen
        with urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as r:
            body = r.read().decode("utf-8", "replace")
        if '"ok"' in body:
            ok(f"Port {port}", "CyberTrace is already running here")
            return
    except Exception:
        pass
    warn(f"Port {port}", "in use by another program; close it, or start CyberTrace with --port 8001 "
                         "and change the backend address in the extension's settings")


def check_extension():
    manifest = REPO / "extension" / "manifest.json"
    if manifest.exists():
        ok("Browser extension", f"{manifest.parent} (load it via chrome://extensions > Load unpacked)")
    else:
        fail("Browser extension", f"{manifest} not found; is this a complete copy of the repository?")


def main() -> int:
    check_python()
    check_packages()
    check_timezone()
    check_tesseract()
    settings = check_storage()
    check_demo(settings)
    check_port()
    check_extension()
    width = max(len(c) for _, c, _ in results)
    print("CyberTrace setup check\n")
    for status, check, detail in results:
        print(f"[{status:4}] {check:<{width}}  {detail}")
    fails = sum(s == "FAIL" for s, _, _ in results)
    warns = sum(s == "WARN" for s, _, _ in results)
    print()
    if fails:
        print(f"{fails} required item(s) missing. Fix the FAIL lines above, then run this again.")
    elif warns:
        print(f"Ready to run. {warns} optional item(s) noted above.")
    else:
        print("Everything is ready.")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
