@echo off
chcp 65001 >nul
title LawPro - העתקה לדיסק און קי
color 0E
echo.
echo ============================================
echo     LawPro - העתקה לדיסק און קי
echo ============================================
echo.
echo  בדקה את הסקריפט עכשיו...
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0העתק-לדיסק-און-קי.ps1"
pause
