@echo off
net session >nul 2>nul
if not errorlevel 1 goto elevated
powershell -NoProfile -Command "Start-Process -FilePath %~f0 -Verb RunAs"
exit /b 0
:elevated
reg add "HKLM\SYSTEM\CurrentControlSet\Services\RavenSecFilter\Instances\RavenSecFilter Instance" /v Altitude /t REG_SZ /d 328020 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\RavenSecFilter\Instances\RavenSecFilter Instance" /v Flags /t REG_DWORD /d 0 /f
fltmc load RavenSecFilter
fltmc filters | findstr /i RavenSec
pause
