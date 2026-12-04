@echo off
setlocal
cd /d "%~dp0"

if not exist "backend\venv\Scripts\python.exe" (
  echo [1/2] First run: creating Python environment...
  python -m venv backend\venv
  if errorlevel 1 goto :nopython

  echo [2/2] Installing dependencies, please wait 2-4 minutes...
  backend\venv\Scripts\python -m pip install --upgrade pip
  backend\venv\Scripts\python -m pip install -r backend\requirements.txt
  if errorlevel 1 goto :pipfail
)

echo Starting SecAI-Detect...
backend\venv\Scripts\python backend\run.py
goto :eof

:nopython
echo.
echo ERROR: Python was not found.
echo Install Python 3.11 or newer from https://www.python.org/downloads/
echo During installation tick "Add python.exe to PATH", then run this file again.
echo.
pause
goto :eof

:pipfail
echo.
echo ERROR: Could not install dependencies. Check the internet connection and try again.
echo.
pause
goto :eof
