# ============================================================
# LawPro - Copy to USB drive
# ============================================================
# What this script does, step by step:
# 1. Checks for a USB drive connected
# 2. Stops the server if running (so DB doesn't get corrupted)
# 3. Copies the whole LawPro folder to the USB
# 4. Verifies everything copied correctly
# 5. Done!
# ============================================================

$ErrorActionPreference = 'Stop'
$host.UI.RawUI.WindowTitle = 'LawPro - Copy to USB'

function Section($msg) {
  Write-Host ''
  Write-Host '============================================================' -ForegroundColor Cyan
  Write-Host "  $msg" -ForegroundColor Cyan
  Write-Host '============================================================' -ForegroundColor Cyan
}

function Ok($msg)   { Write-Host "  [OK]   $msg" -ForegroundColor Green }
function Info($msg) { Write-Host "  [...]  $msg" -ForegroundColor Yellow }
function Err($msg)  { Write-Host "  [ERR]  $msg" -ForegroundColor Red }

Clear-Host
Write-Host ''
Write-Host '  ============================================================'  -ForegroundColor Magenta
Write-Host '     LawPro - Copy software to USB drive (autopilot)'           -ForegroundColor Magenta
Write-Host '  ============================================================'  -ForegroundColor Magenta

# -------- 1. Find USB drives --------
Section 'Step 1/5 - Looking for USB drives'

$usbs = @(Get-WmiObject Win32_LogicalDisk -Filter 'DriveType=2' -ErrorAction SilentlyContinue)
if ($usbs.Count -eq 0) {
  Err 'No USB drive detected!'
  Write-Host ''
  Write-Host '  Please plug in your USB drive and run the script again.' -ForegroundColor Yellow
  Write-Host ''
  Read-Host 'Press Enter to exit'
  exit 1
}

if ($usbs.Count -eq 1) {
  $usb = $usbs[0]
  Ok ("Found USB: {0}\  '{1}'  -  {2:N1} GB free" -f $usb.DeviceID, $usb.VolumeName, ($usb.FreeSpace/1GB))
} else {
  Write-Host ''
  Write-Host '  Several USB drives found:' -ForegroundColor Yellow
  for ($i=0; $i -lt $usbs.Count; $i++) {
    Write-Host ("    [{0}] {1}\  '{2}'  -  {3:N1} GB free" -f ($i+1), $usbs[$i].DeviceID, $usbs[$i].VolumeName, ($usbs[$i].FreeSpace/1GB))
  }
  Write-Host ''
  $choice = Read-Host 'Choose a number (1, 2, ...)'
  $idx = [int]$choice - 1
  if ($idx -lt 0 -or $idx -ge $usbs.Count) { Err 'Invalid choice'; exit 1 }
  $usb = $usbs[$idx]
  Ok ("Selected: {0}\  '{1}'" -f $usb.DeviceID, $usb.VolumeName)
}

$usbRoot = $usb.DeviceID + '\'
$dest = Join-Path $usbRoot 'lawpro'

# -------- 2. Size check --------
Section 'Step 2/5 - Checking source size'
$src = $PSScriptRoot
Info "Source: $src"
Info 'Calculating size (may take 10-20 seconds)...'
$sizeBytes = (Get-ChildItem -Path $src -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
$sizeMB = [math]::Round($sizeBytes / 1MB, 1)
$freeMB = [math]::Round($usb.FreeSpace / 1MB, 1)
Ok ("Source size: $sizeMB MB   |   USB free: $freeMB MB")
if ($sizeMB -gt $freeMB) {
  Err "Not enough room on USB! Need $sizeMB MB but only $freeMB MB free."
  Read-Host 'Press Enter to exit'
  exit 1
}

# -------- 3. Stop the server if running --------
Section 'Step 3/5 - Closing the server (if it is running)'
$nodes = @(Get-Process -Name node -ErrorAction SilentlyContinue)
if ($nodes.Count -gt 0) {
  Info ("Found {0} running node.exe process(es) - stopping them..." -f $nodes.Count)
  Stop-Process -Name node -Force -ErrorAction SilentlyContinue
  Start-Sleep -Seconds 2
  Ok 'Server stopped (so the DB file does not get corrupted during copy)'
} else {
  Ok 'No server is running - good, we can proceed.'
}

# -------- 4. Existing target check --------
Section 'Step 4/5 - Preparing the target folder'
if (Test-Path $dest) {
  Write-Host ''
  Write-Host '  WARNING - there is already a "lawpro" folder on the USB!' -ForegroundColor Yellow
  Write-Host "    Path: $dest" -ForegroundColor Yellow
  Write-Host ''
  Write-Host '    [Y] = delete the old version and replace with the new one' -ForegroundColor White
  Write-Host '    [N] = cancel (do nothing)'                                 -ForegroundColor White
  Write-Host ''
  $answer = Read-Host 'Replace? (Y/N)'
  if ($answer -ne 'Y' -and $answer -ne 'y') {
    Write-Host ''
    Err 'Cancelled by user'
    Read-Host 'Press Enter to exit'
    exit 0
  }
  Info 'Deleting old version on USB...'
  Remove-Item -Recurse -Force $dest
  Ok 'Old version removed'
}

# -------- 5. Copy --------
Section 'Step 5/5 - Copying files to USB (this can take a few minutes)'
Info "From: $src"
Info "To:   $dest"
Write-Host ''
Write-Host '  Please wait - DO NOT remove the USB stick now!' -ForegroundColor Yellow
Write-Host ''

# Use robocopy - far faster than Copy-Item and shows live progress.
# /E   = include all subdirectories (even empty)
# /XD  = exclude folders we do not need (saves time + space)
# /NFL /NDL /NJH /NJS = quieter output
# /R:1 /W:1 = retry once if a file is locked
$excludeDirs = @(
  (Join-Path $src 'backups')      # internal daily backups - not needed for portability
)
$rcArgs = @($src, $dest, '/E', '/R:1', '/W:1', '/MT:8', '/NFL', '/NDL', '/NJH', '/NJS')
foreach ($d in $excludeDirs) { if (Test-Path $d) { $rcArgs += '/XD'; $rcArgs += $d } }

& robocopy.exe @rcArgs | Out-Host
$rcCode = $LASTEXITCODE
# Robocopy: 0/1 = success. 2+ = warning. 8+ = real error.
if ($rcCode -ge 8) {
  Err ("Copy failed (robocopy exit code $rcCode)")
  Read-Host 'Press Enter to exit'
  exit 1
}
Ok 'All files copied successfully'

# -------- 6. Verify --------
Section 'Verification - making sure nothing important is missing'
$critical = @(
  'server\index.js',
  'server\package.json',
  'server\node_modules',
  'server\lawpro_data.json',
  'server\fonts',
  'server\templates',
  'client\public\index.html',
  'הפעל.bat',
  'README_USB.txt'
)
$missing = @()
foreach ($p in $critical) {
  if (Test-Path (Join-Path $dest $p)) {
    Ok $p
  } else {
    Err ("MISSING: $p")
    $missing += $p
  }
}
if ($missing.Count -gt 0) {
  Write-Host ''
  Err 'Some critical files are missing! The copy may be incomplete.'
  Read-Host 'Press Enter to exit'
  exit 1
}

# -------- 7. Done --------
$copiedBytes = (Get-ChildItem -Path $dest -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
$copiedMB = [math]::Round($copiedBytes / 1MB, 1)
$copiedCount = (Get-ChildItem -Path $dest -Recurse -File -ErrorAction SilentlyContinue).Count

Section 'DONE!'
Write-Host ''
Write-Host "   Copied: $copiedCount files, total $copiedMB MB" -ForegroundColor Green
Write-Host "   Target: $dest"                                  -ForegroundColor Green
Write-Host ''
Write-Host '   To use on another computer:' -ForegroundColor Cyan
Write-Host '     1. Plug the USB into that computer'                 -ForegroundColor White
Write-Host '     2. Open the USB drive in Explorer'                  -ForegroundColor White
Write-Host '     3. Open the "lawpro" folder'                        -ForegroundColor White
Write-Host '     4. Double-click "הפעל.bat"'                          -ForegroundColor White
Write-Host '     5. Browser opens at http://localhost:3000'          -ForegroundColor White
Write-Host ''
Write-Host '   IMPORTANT:' -ForegroundColor Yellow
Write-Host '     * The target computer must have Node.js installed (https://nodejs.org)' -ForegroundColor Yellow
Write-Host '     * The USB drive contains real client data - keep it safe!'              -ForegroundColor Yellow
Write-Host '     * Right-click the USB in Explorer -> Turn on BitLocker (encryption)'    -ForegroundColor Yellow
Write-Host ''

# Safe-eject the USB so user can pull it out without "you didn't safely eject" warning
Write-Host '   Safely ejecting the USB...' -ForegroundColor Cyan
try {
  $shell = New-Object -ComObject Shell.Application
  $shell.Namespace(17).ParseName($usb.DeviceID).InvokeVerb('Eject')
  Start-Sleep -Seconds 1
  Ok ("USB safely ejected - you can now remove " + $usb.DeviceID)
} catch {
  Info 'Could not auto-eject. Please eject manually from the system tray.'
}

Write-Host ''
Read-Host 'Press Enter to close this window'
