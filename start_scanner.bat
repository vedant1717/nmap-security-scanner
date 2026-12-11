@echo off
setlocal
title NMAP Security Suite

cd /d "%~dp0"

echo ==================================================
echo   NMAP Security Suite - One-Click Launcher
echo ==================================================

if not exist ".env" (
    if exist ".env.example" (
        copy /Y ".env.example" ".env" >nul
        echo [INFO] Created .env from .env.example
    )
)

set "PY_EXE="
if exist ".venv\Scripts\python.exe" set "PY_EXE=.venv\Scripts\python.exe"
if not defined PY_EXE if exist "venv\Scripts\python.exe" set "PY_EXE=venv\Scripts\python.exe"

if not defined PY_EXE (
    echo [INFO] Creating Python virtual environment in .venv...
    python -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Failed to create virtual environment. Ensure Python is installed and in PATH.
        pause
        exit /b 1
    )
    set "PY_EXE=.venv\Scripts\python.exe"
    echo [INFO] Installing dependencies from requirements.txt...
    "%PY_EXE%" -m pip install -r requirements.txt
    if errorlevel 1 (
        echo [ERROR] Failed to install dependencies.
        pause
        exit /b 1
    )
)

echo [INFO] Starting server on http://127.0.0.1:5001 ...
echo [INFO] Close this window or press Ctrl+C to stop the scanner.
echo.

start "" /B cmd /c "timeout /t 2 /nobreak >nul & start http://127.0.0.1:5001"
"%PY_EXE%" app.py

echo.
echo [INFO] Server stopped.
pause
