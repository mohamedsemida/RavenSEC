@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul
cd /d "%~dp0"
title RavenSEC Defense - Build Driver

echo ============================================================
echo  Building the RavenSEC minifilter driver (.sys)
echo  Requires: Visual Studio 2022 + Windows Driver Kit - WDK
echo  This script does NOT enable test signing and does NOT
echo  install anything. Test-signing is ONLY for an isolated VM.
echo ============================================================
echo.

set "VSWHERE=!ProgramFiles(x86)!\Microsoft Visual Studio\Installer\vswhere.exe"
set "MSBUILD="
if not exist "!VSWHERE!" goto try_path
for /f "usebackq tokens=*" %%I in (`"!VSWHERE!" -latest -products * -requires Microsoft.Component.MSBuild -property installationPath`) do if exist "%%I\MSBuild\Current\Bin\MSBuild.exe" set "MSBUILD=%%I\MSBuild\Current\Bin\MSBuild.exe"

:try_path
if defined MSBUILD goto have_msbuild
where MSBuild.exe >nul 2>nul
if not errorlevel 1 set "MSBUILD=MSBuild.exe"
if defined MSBUILD goto have_msbuild
echo [ERROR] Visual Studio / MSBuild was not found.
echo Install Visual Studio 2022 Community with:
echo - or use the offline EWDK ISO: mount it, run
echo   LaunchBuildEnv.cmd, then run this file in that window -
echo   - Desktop development with C++
echo   - Windows Driver Kit - WDK - for Windows 10/11
echo Then run this file again. See START_HERE_AR.txt.
pause
exit /b 1

:have_msbuild
echo MSBuild: !MSBUILD!
set "KITS=!ProgramFiles(x86)!\Windows Kits\10\Include"
set "WDK_OK="
for /d %%D in ("!KITS!\*") do if exist "%%D\km\fltKernel.h" set "WDK_OK=%%D"
if defined WDK_OK goto have_wdk
rem --- EWDK offline build environment (LaunchBuildEnv.cmd) ---
if defined WDKContentRoot for /d %%D in ("!WDKContentRoot!Include\*") do if exist "%%D\km\fltKernel.h" set "WDK_OK=%%D"
if defined WDK_OK goto have_wdk
if defined WindowsSdkDir for /d %%D in ("!WindowsSdkDir!Include\*") do if exist "%%D\km\fltKernel.h" set "WDK_OK=%%D"
if defined WDK_OK goto have_wdk
echo [ERROR] Windows Driver Kit headers were not found.
echo Expected fltKernel.h under Windows Kits\10\Include\VERSION\km
echo Install the WDK matching your Visual Studio, then retry.
echo Offline option: mount the EWDK ISO, run LaunchBuildEnv.cmd
echo from it, then run this file inside that command window.
pause
exit /b 1

:have_wdk
echo WDK headers: !WDK_OK!
for %%D in ("!WDK_OK!") do set "WDK_VER=%%~nxD"
echo WDK version: !WDK_VER!
rem Build Tools-only installs may not register the WDK include/lib paths
rem with MSBuild, so pass them explicitly for this build.
set "INCLUDE=!WDK_OK!\km;!WDK_OK!\shared;!INCLUDE!"
set "WDK_LIB=!ProgramFiles(x86)!\Windows Kits\10\Lib\!WDK_VER!\km\x64"
if exist "!WDK_LIB!" set "LIB=!WDK_LIB!;!LIB!"
echo.
echo Building driver\RavenSecDefenseDriver.sln - Release, x64 ...
"!MSBUILD!" "%CD%\driver\RavenSecDefenseDriver.sln" /m /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=!WDK_VER! /p:SkipPackageVerification=true /p:ApiValidator_Enable=false
set "RC=!ERRORLEVEL!"
if "!RC!"=="0" goto build_ok
echo.
echo [ERROR] Driver build failed with exit code !RC!.
echo Check the MSBuild errors above - usually WDK/VS version mismatch.
pause
exit /b !RC!

:build_ok
set "SYS_FILE="
for /r "%CD%\driver" %%F in (RavenSecFilter.sys) do set "SYS_FILE=%%F"
if defined SYS_FILE goto have_sys
echo [ERROR] Build reported success but RavenSecFilter.sys was not found.
pause
exit /b 1

:have_sys
for %%F in ("!SYS_FILE!") do set "SYS_DIR=%%~dpF"
if not exist "!SYS_DIR!RavenSecFilter.inf" copy /y "%CD%\driver\RavenSecFilter.inf" "!SYS_DIR!RavenSecFilter.inf" >nul
echo.
echo Driver built: !SYS_FILE!
echo Next steps - isolated VM for test-signed builds:
echo   1. Test-sign ONLY inside a snapshotted VM, never silently.
echo   2. Run 6_Install_Service_Admin.bat as administrator.
echo   3. Verify: fltmc.exe filters  +  sc.exe query RavenSECDefense
echo   4. Run 5_Status_Doctor.bat - protection_level should show
echo      the minifilter loaded.
pause
exit /b 0
