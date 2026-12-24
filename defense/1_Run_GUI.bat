@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"
title RavenSEC Defense - GUI

rem --- Find Python 3.11+ (py launcher first, then python on PATH) ---
set "PY_CMD="
py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3,11) else 1)" >nul 2>nul
if not errorlevel 1 set "PY_CMD=py -3"
if not defined PY_CMD (
  python -c "import sys; raise SystemExit(0 if sys.version_info >= (3,11) else 1)" >nul 2>nul
  if not errorlevel 1 set "PY_CMD=python"
)
if not defined PY_CMD (
  echo [ERROR] Python 3.11 or newer was not found.
  echo Install it from https://www.python.org/downloads/
  echo IMPORTANT: tick "Add python.exe to PATH" during setup, then try again.
  echo See START_HERE_AR.txt for step-by-step instructions.
  pause
  exit /b 1
)

set "PYTHONPATH=%CD%\src;%PYTHONPATH%"
if not defined LOCALAPPDATA set "LOCALAPPDATA=%USERPROFILE%\AppData\Local"
set "RAVEN_STATE=%LOCALAPPDATA%\RavenSEC\Defense"
set "RAVEN_CONFIG=%RAVEN_STATE%\config.json"
if not exist "%RAVEN_STATE%" mkdir "%RAVEN_STATE%"
%PY_CMD% -m ravensec_defense ensure-config "%RAVEN_CONFIG%" >nul
if errorlevel 1 (
  echo [ERROR] Could not create or validate the config:
  echo   %RAVEN_CONFIG%
  echo Run 5_Status_Doctor.bat to see the exact problem.
  pause
  exit /b 1
)

echo Opening RavenSEC Defense interface...
echo Protection scope: real Windows user files (whole device).
echo Dummy files are only canaries / lab tests.
%PY_CMD% -m ravensec_defense --config "%RAVEN_CONFIG%" gui
if errorlevel 1 (
  echo.
  echo [ERROR] The GUI could not start. Run 5_Status_Doctor.bat for details.
  pause
  exit /b 1
)
