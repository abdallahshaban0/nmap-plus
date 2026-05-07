@echo off
:: run.bat — start Nmap+ on Windows

echo.
echo   ◈  NMAP+ — Intelligent Reconnaissance Framework
echo   ─────────────────────────────────────────────────
echo.

where python >nul 2>&1
if errorlevel 1 (
  echo   [ERROR] Python 3 is not installed or not in PATH.
  pause & exit /b 1
)

where nmap >nul 2>&1
if errorlevel 1 (
  echo   [WARN] nmap not found. Download from https://nmap.org/download.html
  echo.
)

if not exist ".venv" (
  echo   [*] Creating virtual environment...
  python -m venv .venv
)

call .venv\Scripts\activate.bat

echo   [*] Installing dependencies...
pip install -q -r requirements.txt

echo.
echo   [+] Starting server: http://127.0.0.1:5000
echo.
python app.py

pause
