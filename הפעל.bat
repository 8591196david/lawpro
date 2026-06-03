@echo off
title LawPro
color 0B
echo.
echo ============================================
echo     LawPro - Law Office Management
echo ============================================
echo.

set "NODE_EXE="
if exist "%~dp0node\node.exe" (
  set "NODE_EXE=%~dp0node\node.exe"
  echo  Using portable Node.js from the USB drive...
) else (
  echo  Portable Node not found - using system Node.js...
  set "NODE_EXE=node"
)

echo.
echo  Starting server...
echo  Browser will open at http://localhost:3000
echo.
echo  -- DO NOT CLOSE THIS WINDOW WHILE WORKING --
echo.

cd /d "%~dp0server"
start "" "http://localhost:3000"
"%NODE_EXE%" index.js

echo.
echo  Server stopped. Press any key to close.
pause >nul
