@echo off
title LawPro - Service Status
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0service-control.ps1" status
echo.
pause
