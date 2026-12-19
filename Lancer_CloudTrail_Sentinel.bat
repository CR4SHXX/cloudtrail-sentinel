@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Environnement absent. Executez d'abord Installer.ps1 selon le README.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" web_app.py --port 8013 --open
pause
