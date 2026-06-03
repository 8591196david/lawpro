@echo off
title LawPro - Restart Service
:: Auto-elevate to admin
net session >nul 2>&1
if %errorLevel% neq 0 (
  powershell -Command "Start-Process cmd -ArgumentList '/c','""%~f0""' -Verb RunAs"
  exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0service-control.ps1" restart
echo.
pause
