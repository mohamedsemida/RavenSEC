@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul
cd /d "%~dp0"
title RavenSEC Defense - Install Service - Admin

rem --- Elevate if needed ---
net session >nul 2>nul
if not errorlevel 1 goto elevated
echo Requesting administrator rights...
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
exit /b 0

:elevated
echo ============================================================
echo  Installing RavenSEC Defense as a Windows service.
echo  Coverage: whole-Windows user data - all profiles / fixed
echo  drives - Windows/system folders excluded.
echo  Dummy files are only canaries and the safe lab test.
echo ------------------------------------------------------------
echo  This installer NEVER enables test signing. A test-signed
echo  driver belongs ONLY inside an isolated, snapshotted VM.
echo ============================================================
echo.

set "DRIVER_SYS="
for /r "%CD%\driver" %%F in (*.sys) do set "DRIVER_SYS=%%F"
if defined DRIVER_SYS goto install_enforce

echo [WARN] No built driver .sys found under driver\.
echo Installing the service in MONITOR fallback mode only:
echo detection/response after changes, NO pre-write blocking claim.
echo To build the driver first, run 7_Build_Driver.bat
echo - needs Visual Studio + Windows Driver Kit.
powershell -NoProfile -ExecutionPolicy Bypass -File "%CD%\installer\install.ps1" -Mode monitor -SkipDriver
goto install_done

:install_enforce
echo Built driver found: !DRIVER_SYS!
echo Installing in ENFORCE mode with the minifilter.
powershell -NoProfile -ExecutionPolicy Bypass -File "%CD%\installer\install.ps1" -Mode enforce

:install_done
set "RC=!ERRORLEVEL!"
echo.
if not "!RC!"=="0" goto install_failed
echo Install finished. Verify with:
echo   sc.exe query RavenSECDefense
echo   fltmc.exe filters
echo   5_Status_Doctor.bat
pause
exit /b 0

:install_failed
echo [ERROR] Install failed with exit code !RC!. See messages above.
pause
exit /b !RC!
