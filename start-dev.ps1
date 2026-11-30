<#
.SYNOPSIS
    Starts SentinelRE FastAPI Backend (127.0.0.1:8000) and Vite React Frontend (127.0.0.1:5173).
#>
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "Starting SentinelRE Backend on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
$BackendCmd = "cd `"$Root`"; `$env:PYTHONPATH='backend'; .\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000"
Start-Process powershell -ArgumentList "-NoExit", "-Command", $BackendCmd

Write-Host "Starting SentinelRE Frontend on http://127.0.0.1:5173 ..." -ForegroundColor Green
$FrontendCmd = "cd `"$Root\frontend`"; npm run dev"
Start-Process powershell -ArgumentList "-NoExit", "-Command", $FrontendCmd

Write-Host "Open http://127.0.0.1:5173 in your browser (or http://127.0.0.1:8000 for bundled UI + API docs at /docs)." -ForegroundColor Yellow
