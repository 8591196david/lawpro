@echo off
title LawPro - Install Windows Service
:: Auto-elevate to admin
net session >nul 2>&1
if %errorLevel% neq 0 (
  echo Requesting administrator permission...
  powershell -Command "Start-Process cmd -ArgumentList '/c','""%~f0""' -Verb RunAs"
  exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0service-install.ps1"
pause
