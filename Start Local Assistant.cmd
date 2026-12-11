@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo Run Setup OSINT.cmd first.
    pause
    exit /b 2
)
".venv\Scripts\python.exe" scripts\start_local_model.py
if errorlevel 1 (
    pause
    exit /b 2
)
echo Open Launch OSINT.cmd, choose a case, then Research desk and Run local model.
pause
