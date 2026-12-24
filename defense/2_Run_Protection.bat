@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"
title RavenSEC Defense - Protection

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

echo ============================================================
echo  RavenSEC Defense - whole-Windows user-data protection
echo  Covers Documents/Desktop/Pictures/Downloads/Music/Videos/
echo  OneDrive etc. for user profiles, plus protected file types
echo  elsewhere on fixed drives. Windows/system folders excluded.
echo  Dummy files are ONLY canaries and the safe lab test.
echo ------------------------------------------------------------
echo  Without the built+signed minifilter driver this runs in
echo  polling fallback: it detects/responds AFTER changes land
echo  and cannot guarantee pre-write blocking across Windows.
echo  For true pre-write blocking: 7_Build_Driver.bat, then
echo  6_Install_Service_Admin.bat (test-signing ONLY in a VM).
echo ============================================================
echo Press Ctrl+C to stop.
echo.
%PY_CMD% -m ravensec_defense --config "%RAVEN_CONFIG%" serve
set "RC=%ERRORLEVEL%"
echo.
echo RavenSEC Defense stopped (exit code %RC%).
pause
exit /b %RC%
