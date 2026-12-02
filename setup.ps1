# CyberTrace one-command setup for Windows.
#
#   powershell -ExecutionPolicy Bypass -File setup.ps1            # first time, or after pulling changes
#   powershell -ExecutionPolicy Bypass -File setup.ps1 -SkipTests # faster
#   powershell -ExecutionPolicy Bypass -File setup.ps1 -ResetDemo # wipe backend\storage and reload the 4 demo complaints
#
# Creates backend\.venv, installs the packages, finds Tesseract, checks the machine (scripts\doctor.py),
# runs the tests and loads the demo complaints. Safe to run again: each step skips what is already done.
param([switch]$SkipTests, [switch]$ResetDemo)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Backend = Join-Path $Root "backend"
$Venv = Join-Path $Backend ".venv"
$Py = Join-Path $Venv "Scripts\python.exe"

function Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }

Step "Finding Python 3.10 or newer"
$exe = $null; $pre = @()
foreach ($c in @("py -3.11", "py -3", "python")) {
    $parts = $c -split " "
    $tryExe = $parts[0]
    $tryPre = @($parts | Select-Object -Skip 1)
    try {
        $v = (& $tryExe @tryPre -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null | Out-String).Trim()
        if ($LASTEXITCODE -eq 0 -and $v -and [version]$v -ge [version]"3.10") { $exe = $tryExe; $pre = $tryPre; break }
    } catch { }
}
if (-not $exe) { throw "Python 3.10+ not found. Install Python 3.11 from python.org (tick 'Add to PATH'), then run this again." }
Write-Host "Using $exe $($pre -join ' ') (Python $v)"

if (-not (Test-Path $Py)) {
    Step "Creating the virtual environment in backend\.venv"
    & $exe @pre -m venv $Venv
}

Step "Installing packages (first time takes a few minutes)"
& $Py -m pip install --quiet --upgrade pip
& $Py -m pip install --quiet -r (Join-Path $Backend "requirements.txt")
if ($LASTEXITCODE -ne 0) { throw "pip install failed; check your internet connection and run this again." }

Step "Looking for Tesseract OCR (needed to read screenshots)"
$tess = [Environment]::GetEnvironmentVariable("CYBERTRACE_TESSERACT_CMD", "User")
$default = "C:\Program Files\Tesseract-OCR\tesseract.exe"
if (-not $tess -and (Test-Path $default)) {
    [Environment]::SetEnvironmentVariable("CYBERTRACE_TESSERACT_CMD", $default, "User")
    $tess = $default
    Write-Host "Found $default and saved it as CYBERTRACE_TESSERACT_CMD"
}
if ($tess) { $env:CYBERTRACE_TESSERACT_CMD = $tess; Write-Host "Tesseract: $tess" }
else { Write-Host "Tesseract not found. Screenshots will be refused until you install it: https://github.com/UB-Mannheim/tesseract/wiki" -ForegroundColor Yellow }

Push-Location $Backend
try {
    if ($ResetDemo -and (Test-Path "storage")) {
        Step "Removing backend\storage (demo database and uploaded evidence)"
        Remove-Item -Recurse -Force "storage"
    }

    Step "Checking this computer"
    & $Py scripts\doctor.py
    if ($LASTEXITCODE -ne 0) { throw "Fix the FAIL items above, then run setup again." }

    if (-not $SkipTests) {
        Step "Running the tests"
        & $Py -m pytest -q
        if ($LASTEXITCODE -ne 0) { throw "Some tests failed (see above). The demo may still work, but please report this." }
    }

    Step "Loading the four demo complaints"
    & $Py scripts\load_demo_case.py
} finally { Pop-Location }

Write-Host "`nSetup complete." -ForegroundColor Green
Write-Host "Next:"
Write-Host "  1. Start the server:   powershell -ExecutionPolicy Bypass -File run.ps1"
Write-Host "  2. In Chrome open chrome://extensions, turn on Developer mode, click 'Load unpacked' and pick the 'extension' folder."
Write-Host "  3. Open http://localhost:8000/portal, pick a MOCK complaint and click the CyberTrace toolbar icon."
