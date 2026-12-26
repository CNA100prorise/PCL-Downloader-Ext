@echo off
cd /d "%~dp0"
if exist "python\python.exe" (
  "python\python.exe" "native_host.py"
) else if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" "native_host.py"
)
