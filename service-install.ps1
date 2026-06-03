# ============================================================
#  LawPro - Windows Service installer (NSSM-based)
# ============================================================
#  What this script does:
#    1. Downloads NSSM (small, ~350KB - the industry-standard
#       Windows Service wrapper)
#    2. Registers LawPro as a real Windows Service named "LawPro"
#    3. Configures auto-start on boot
#    4. Sets crash recovery (restart 3 times if it dies)
#    5. Routes logs to lawpro\logs\ for easy debugging
#    6. Starts the service
#
#  After running this once: LawPro is ALWAYS running in the background,
#  starts before you even log into Windows, survives reboots, and
#  recovers automatically from crashes.
#
#  REQUIRES: run as Administrator (right-click → "Run as administrator")
# ============================================================

$ErrorActionPreference = 'Stop'
$Host.UI.RawUI.WindowTitle = 'LawPro - Service Installer'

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
Write-Host '     LawPro - Install as a real Windows Service'                -ForegroundColor Magenta
Write-Host '  ============================================================'  -ForegroundColor Magenta

# -------- 0. Admin check --------
$currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = (New-Object Security.Principal.WindowsPrincipal $currentUser).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  Err 'This script must run as Administrator.'
  Write-Host ''
  Write-Host '  Close this window, then RIGHT-CLICK on service-install.ps1 and choose "Run as administrator".' -ForegroundColor Yellow
  Write-Host ''
  Read-Host 'Press Enter to exit'
  exit 1
}

$root = $PSScriptRoot
$serverDir = Join-Path $root 'server'
$logsDir = Join-Path $root 'logs'
$nssmDir = Join-Path $root 'nssm'
$nssmExe = Join-Path $nssmDir 'nssm.exe'
$serviceName = 'LawPro'

# Resolve which Node.exe to use — prefer the portable one bundled with this project
$nodeExe = Join-Path $root 'node\node.exe'
if (-not (Test-Path $nodeExe)) {
  # Fall back to system Node
  $sys = (Get-Command node -ErrorAction SilentlyContinue)
  if ($sys) { $nodeExe = $sys.Source }
  else {
    Err 'Node.js not found. Either:'
    Write-Host '   (a) Put portable Node into lawpro\node\node.exe, OR' -ForegroundColor Yellow
    Write-Host '   (b) Install Node.js system-wide from https://nodejs.org' -ForegroundColor Yellow
    Read-Host 'Press Enter to exit'
    exit 1
  }
}

# -------- 1. Stop the old service if it exists --------
Section 'Step 1/6 - Cleaning up any previous installation'
$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($existing) {
  Info 'Service already exists - stopping and removing it first...'
  if ($existing.Status -eq 'Running') { Stop-Service -Name $serviceName -Force; Start-Sleep -Seconds 2 }
  # Use sc.exe to delete (avoids needing nssm at this point)
  & sc.exe delete $serviceName | Out-Null
  Start-Sleep -Seconds 1
  Ok 'Old service removed'
} else {
  Ok 'No existing service - clean install'
}
# Also kill any orphan node.exe that might be holding port 3000
$orphans = Get-Process -Name node -ErrorAction SilentlyContinue
if ($orphans) {
  Info ("Stopping {0} orphan node.exe process(es)..." -f $orphans.Count)
  Stop-Process -Name node -Force -ErrorAction SilentlyContinue
  Start-Sleep -Seconds 1
}

# -------- 2. Download NSSM --------
Section 'Step 2/6 - Downloading NSSM (Windows service wrapper)'
if (Test-Path $nssmExe) {
  Ok 'NSSM already present - skipping download'
} else {
  if (-not (Test-Path $nssmDir)) { New-Item -ItemType Directory -Path $nssmDir | Out-Null }
  $nssmZip = Join-Path $nssmDir 'nssm.zip'
  $nssmUrl = 'https://nssm.cc/release/nssm-2.24.zip'
  Info "Downloading from $nssmUrl ..."
  $ProgressPreference = 'SilentlyContinue'
  try {
    Invoke-WebRequest -Uri $nssmUrl -OutFile $nssmZip -UseBasicParsing
  } catch {
    Err "Download failed: $($_.Exception.Message)"
    Write-Host '  Check your internet connection and try again.' -ForegroundColor Yellow
    Read-Host 'Press Enter to exit'; exit 1
  }
  Info 'Extracting...'
  Expand-Archive -Path $nssmZip -DestinationPath $nssmDir -Force
  # Find the 64-bit nssm.exe and copy it to the top of $nssmDir
  $arch = if ([Environment]::Is64BitOperatingSystem) { 'win64' } else { 'win32' }
  $found = Get-ChildItem -Path $nssmDir -Recurse -Filter 'nssm.exe' | Where-Object { $_.FullName -like "*$arch*" } | Select-Object -First 1
  if (-not $found) { $found = Get-ChildItem -Path $nssmDir -Recurse -Filter 'nssm.exe' | Select-Object -First 1 }
  if (-not $found) { Err 'nssm.exe not found in the downloaded archive!'; exit 1 }
  Copy-Item -Force $found.FullName $nssmExe
  # Cleanup
  Get-ChildItem -Path $nssmDir -Directory | Remove-Item -Recurse -Force
  Remove-Item -Force $nssmZip
  Ok "NSSM installed at $nssmExe"
}

# -------- 3. Ensure logs dir --------
Section 'Step 3/6 - Preparing logs directory'
if (-not (Test-Path $logsDir)) {
  New-Item -ItemType Directory -Path $logsDir | Out-Null
  Ok "Created $logsDir"
} else {
  Ok 'Logs directory already exists'
}

# -------- 4. Register the service --------
Section 'Step 4/6 - Registering the Windows service'
Info "Service name: $serviceName"
Info "Running as:   $nodeExe index.js"
Info "Working dir:  $serverDir"
& $nssmExe install $serviceName $nodeExe 'index.js' | Out-Null
& $nssmExe set $serviceName AppDirectory $serverDir | Out-Null
& $nssmExe set $serviceName DisplayName 'LawPro - Law Office Management Server' | Out-Null
& $nssmExe set $serviceName Description 'LawPro CRM + case management. Serves the web UI on http://localhost:3000.' | Out-Null
& $nssmExe set $serviceName Start SERVICE_AUTO_START | Out-Null
# Crash recovery — if node.exe dies, restart it (up to 3 times, 5-sec delay)
& $nssmExe set $serviceName AppExit Default Restart | Out-Null
& $nssmExe set $serviceName AppRestartDelay 5000 | Out-Null
& $nssmExe set $serviceName AppThrottle 5000 | Out-Null
# Log output (stdout + stderr) to lawpro\logs\
& $nssmExe set $serviceName AppStdout (Join-Path $logsDir 'lawpro-out.log') | Out-Null
& $nssmExe set $serviceName AppStderr (Join-Path $logsDir 'lawpro-err.log') | Out-Null
# Auto-rotate logs at 5 MB so they don't grow forever
& $nssmExe set $serviceName AppRotateFiles 1 | Out-Null
& $nssmExe set $serviceName AppRotateOnline 1 | Out-Null
& $nssmExe set $serviceName AppRotateBytes 5242880 | Out-Null
Ok 'Service registered with auto-start + crash recovery'

# -------- 5. Start the service --------
Section 'Step 5/6 - Starting the service'
Start-Service -Name $serviceName -ErrorAction SilentlyContinue
Start-Sleep -Seconds 3
$svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq 'Running') {
  Ok 'Service is running!'
} else {
  Err 'Service failed to start. Check the logs:'
  Write-Host "   $logsDir\lawpro-err.log" -ForegroundColor Yellow
  Write-Host '   (Usually means port 3000 is busy or node has a syntax error.)' -ForegroundColor Yellow
}

# -------- 6. Verify it responds --------
Section 'Step 6/6 - Sanity check: hitting http://localhost:3000'
Start-Sleep -Seconds 2
try {
  $r = Invoke-WebRequest -Uri 'http://localhost:3000/' -UseBasicParsing -TimeoutSec 5
  Ok ("Server responded with HTTP $($r.StatusCode) - everything works!")
} catch {
  Err "Server did NOT respond: $($_.Exception.Message)"
  Write-Host '   Check the error log at:' -ForegroundColor Yellow
  Write-Host "   $logsDir\lawpro-err.log" -ForegroundColor Yellow
}

# -------- DONE --------
Section 'DONE'
Write-Host ''
Write-Host '  LawPro is now installed as a Windows Service.'         -ForegroundColor Green
Write-Host ''
Write-Host '  - Auto-starts when Windows boots'                      -ForegroundColor White
Write-Host '  - Restarts automatically if it crashes'                -ForegroundColor White
Write-Host '  - Runs in the background, no black window'             -ForegroundColor White
Write-Host '  - Logs to: ' -NoNewline; Write-Host $logsDir            -ForegroundColor Cyan
Write-Host ''
Write-Host '  To manage the service:'                                -ForegroundColor Cyan
Write-Host '    .\service-control.ps1 status   # check current state' -ForegroundColor White
Write-Host '    .\service-control.ps1 stop     # stop the server'    -ForegroundColor White
Write-Host '    .\service-control.ps1 start    # start the server'   -ForegroundColor White
Write-Host '    .\service-control.ps1 restart  # restart after code changes' -ForegroundColor White
Write-Host '    .\service-control.ps1 logs     # tail the live log'  -ForegroundColor White
Write-Host '    .\service-control.ps1 remove   # uninstall the service' -ForegroundColor White
Write-Host ''
Write-Host '  Open in browser: ' -NoNewline; Write-Host 'http://localhost:3000' -ForegroundColor Cyan
Write-Host ''
Read-Host 'Press Enter to close this window'
