@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo [pcl-scan-helper] .venv not found. Please run install-helper.cmd first.
  pause
  exit /b 1
)
echo [pcl-scan-helper] Starting local scan helper on http://127.0.0.1:47821 ...
echo Keep this window open while you need local scanning. Close it to stop. Press Ctrl+C to stop.
".venv\Scripts\python.exe" "scanner_helper.py" %*
if errorlevel 1 pause
