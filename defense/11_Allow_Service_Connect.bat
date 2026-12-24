@echo off
net session >nul 2>nul
if not errorlevel 1 goto elevated
powershell -NoProfile -Command "Start-Process -FilePath %~f0 -Verb RunAs"
exit /b 0
:elevated
reg add "HKLM\SYSTEM\CurrentControlSet\Services\RavenSecFilter\Parameters" /v RequireServicePath /t REG_DWORD /d 0 /f
echo Done. Restart protection as administrator.
pause
