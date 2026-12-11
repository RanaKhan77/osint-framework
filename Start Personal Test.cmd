@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo Run Setup OSINT.cmd first.
    pause
    exit /b 2
)
".venv\Scripts\python.exe" scripts\personal_test.py
if errorlevel 1 pause
