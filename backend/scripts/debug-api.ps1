# Start API under debugpy and wait for Cursor to attach (port 5678).
# Usage (from repo):  pwsh backend/scripts/debug-api.ps1
# Then Run and Debug -> "Debug FastAPI (attach)" -> F5
# Then use the app in the browser; breakpoints in build.py will hit.

$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

$python = Join-Path (Get-Location) ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
  Write-Error "Missing $python — run: uv sync"
}

$env:PYTHONPATH = (Join-Path (Get-Location) "src")
Write-Host "Waiting for debugger attach on localhost:5678 ..."
Write-Host "In Cursor: Run and Debug -> Debug FastAPI (attach) -> F5"

& $python -m debugpy --listen 5678 --wait-for-client -m uvicorn `
  sentinel_brief.api.main:app `
  --host 127.0.0.1 `
  --port 8000
