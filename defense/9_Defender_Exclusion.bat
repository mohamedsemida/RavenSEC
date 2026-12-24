@echo off
setlocal
cd /d "%~dp0"
title RavenSEC Defense - Defender Exclusion - VM ONLY
net session >nul 2>nul
if not errorlevel 1 goto elevated
powershell -NoProfile -Command "Start-Process -FilePath %~f0 -Verb RunAs"
exit /b 0
:elevated
echo Adding Defender exclusions for RavenSEC in this VM only...
powershell -NoProfile -ExecutionPolicy Bypass -File "%CD%\9_Defender_Exclusion.ps1"
echo Done. Now run 6_Install_Service_Admin.bat
pause
