# Start the CyberTrace server on this computer only (127.0.0.1) and open the mock portal.
#
#   powershell -ExecutionPolicy Bypass -File run.ps1             # port 8000
#   powershell -ExecutionPolicy Bypass -File run.ps1 -Port 8001  # if 8000 is taken (also change it in the extension)
#   powershell -ExecutionPolicy Bypass -File run.ps1 -NoBrowser
#
# Stop the server with Ctrl+C.
param([int]$Port = 8000, [switch]$NoBrowser)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Backend = Join-Path $Root "backend"
$Py = Join-Path $Backend ".venv\Scripts\python.exe"
if (-not (Test-Path $Py)) { throw "Not set up yet. Run first:  powershell -ExecutionPolicy Bypass -File setup.ps1" }

$tess = [Environment]::GetEnvironmentVariable("CYBERTRACE_TESSERACT_CMD", "User")
if ($tess -and -not $env:CYBERTRACE_TESSERACT_CMD) { $env:CYBERTRACE_TESSERACT_CMD = $tess }

$url = "http://localhost:$Port/portal"
Write-Host "CyberTrace is starting on $url (only this computer can reach it). Press Ctrl+C to stop." -ForegroundColor Green
Write-Host "Extension: chrome://extensions > Developer mode > Load unpacked > the 'extension' folder."
if (-not $NoBrowser) {
    Start-Job -ScriptBlock { param($u) Start-Sleep -Seconds 3; Start-Process $u } -ArgumentList $url | Out-Null
}
Push-Location $Backend
try { & $Py -m uvicorn app.main:app --host 127.0.0.1 --port $Port }
finally { Pop-Location }
