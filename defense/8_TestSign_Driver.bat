@echo off
setlocal
cd /d "%~dp0"
title RavenSEC Defense - Test-Sign Driver - VM ONLY
net session >nul 2>nul
if not errorlevel 1 goto elevated
echo Requesting administrator rights...
powershell -NoProfile -Command "Start-Process -FilePath %~f0 -Verb RunAs"
exit /b 0
:elevated
echo ============================================================
echo  Test-signing the RavenSEC driver catalog.
echo  VM ONLY - isolated, snapshotted, Test Mode ON.
echo ============================================================
powershell -NoProfile -ExecutionPolicy Bypass -File "%CD%\8_TestSign_Driver.ps1"
echo.
pause
