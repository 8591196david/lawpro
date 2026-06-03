# ============================================================
#  LawPro - Service Control Panel
# ============================================================
#  Quick management of the LawPro Windows service.
#
#  Usage (from PowerShell):
#    .\service-control.ps1 status    - show current state + uptime + memory
#    .\service-control.ps1 start     - start the server
#    .\service-control.ps1 stop      - stop the server (graceful)
#    .\service-control.ps1 restart   - restart (use after code/template changes)
#    .\service-control.ps1 logs      - tail the live log (Ctrl+C to exit)
#    .\service-control.ps1 errors    - show the last 50 error log lines
#    .\service-control.ps1 backup    - manual backup of DB + uploads
#    .\service-control.ps1 remove    - uninstall the service entirely
# ============================================================

param([string]$action = 'status')

$serviceName = 'LawPro'
$root = $PSScriptRoot
$logsDir = Join-Path $root 'logs'
$outLog  = Join-Path $logsDir 'lawpro-out.log'
$errLog  = Join-Path $logsDir 'lawpro-err.log'
$nssmExe = Join-Path $root 'nssm\nssm.exe'

function Ok($msg)   { Write-Host "  [OK]   $msg" -ForegroundColor Green }
function Info($msg) { Write-Host "  [...]  $msg" -ForegroundColor Yellow }
function Err($msg)  { Write-Host "  [ERR]  $msg" -ForegroundColor Red }

function Test-Admin {
  $u = [Security.Principal.WindowsIdentity]::GetCurrent()
  return (New-Object Security.Principal.WindowsPrincipal $u).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Require-Admin {
  if (-not (Test-Admin)) {
    Err "This action requires Administrator. Right-click PowerShell and choose 'Run as administrator'."
    exit 1
  }
}

function Get-LawProService {
  return Get-Service -Name $serviceName -ErrorAction SilentlyContinue
}

switch ($action.ToLower()) {

  'status' {
    Write-Host ''
    Write-Host '  LawPro Service Status' -ForegroundColor Cyan
    Write-Host '  ====================' -ForegroundColor Cyan
    $svc = Get-LawProService
    if (-not $svc) {
      Err 'Service not installed. Run service-install.ps1 first.'
      exit 1
    }
    # Status with color
    $color = if ($svc.Status -eq 'Running') { 'Green' } else { 'Red' }
    Write-Host "  Status:   " -NoNewline; Write-Host $svc.Status -ForegroundColor $color
    Write-Host "  Start:    $($svc.StartType)"
    # node.exe process info
    $proc = Get-Process -Name node -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($proc) {
      $memMB = [math]::Round($proc.WorkingSet64 / 1MB, 1)
      $uptime = (Get-Date) - $proc.StartTime
      Write-Host "  PID:      $($proc.Id)"
      Write-Host "  Memory:   $memMB MB"
      Write-Host "  Uptime:   $($uptime.Days)d $($uptime.Hours)h $($uptime.Minutes)m"
    }
    # HTTP responsiveness
    try {
      $r = Invoke-WebRequest -Uri 'http://localhost:3000/' -UseBasicParsing -TimeoutSec 3
      Write-Host "  HTTP:     " -NoNewline; Write-Host "Responding (HTTP $($r.StatusCode))" -ForegroundColor Green
    } catch {
      Write-Host "  HTTP:     " -NoNewline; Write-Host 'Not responding' -ForegroundColor Red
    }
    # Recent log size
    if (Test-Path $errLog) {
      $errSize = [math]::Round((Get-Item $errLog).Length / 1KB, 1)
      Write-Host "  Errors:   $errSize KB in lawpro-err.log"
    }
    Write-Host ''
  }

  'start' {
    Require-Admin
    Info 'Starting LawPro service...'
    Start-Service -Name $serviceName
    Start-Sleep -Seconds 2
    $svc = Get-LawProService
    if ($svc.Status -eq 'Running') { Ok 'Service is running' } else { Err 'Failed to start - check the error log' }
  }

  'stop' {
    Require-Admin
    Info 'Stopping LawPro service (graceful)...'
    Stop-Service -Name $serviceName -Force
    Start-Sleep -Seconds 2
    Ok 'Service stopped'
  }

  'restart' {
    Require-Admin
    Info 'Restarting LawPro service...'
    Restart-Service -Name $serviceName -Force
    Start-Sleep -Seconds 3
    $svc = Get-LawProService
    if ($svc.Status -eq 'Running') {
      Ok 'Service restarted successfully'
      try {
        Invoke-WebRequest -Uri 'http://localhost:3000/' -UseBasicParsing -TimeoutSec 3 | Out-Null
        Ok 'HTTP responding'
      } catch { Err 'HTTP not responding yet - give it a few seconds and check status' }
    } else {
      Err 'Service failed to come back up - check logs'
    }
  }

  'logs' {
    if (-not (Test-Path $outLog)) {
      Err "Log file not found: $outLog"
      Write-Host '  Has the service ever started?' -ForegroundColor Yellow
      exit 1
    }
    Write-Host ''
    Write-Host '  Tailing LawPro log live. Press Ctrl+C to exit.' -ForegroundColor Cyan
    Write-Host '  ----------------------------------------------' -ForegroundColor Cyan
    Get-Content -Path $outLog -Tail 30 -Wait
  }

  'errors' {
    if (-not (Test-Path $errLog)) {
      Ok 'No error log file - no errors recorded yet!'
      exit 0
    }
    $size = (Get-Item $errLog).Length
    if ($size -eq 0) {
      Ok 'Error log is empty - no errors!'
      exit 0
    }
    Write-Host ''
    Write-Host "  Last 50 lines of $errLog :" -ForegroundColor Cyan
    Write-Host '  -------------------------------------------------' -ForegroundColor Cyan
    Get-Content -Path $errLog -Tail 50
  }

  'backup' {
    Info 'Creating manual backup...'
    $ts = Get-Date -Format 'yyyy-MM-dd_HHmm'
    $backupDir = Join-Path $root "server\backups"
    if (-not (Test-Path $backupDir)) { New-Item -ItemType Directory -Path $backupDir | Out-Null }
    $out = Join-Path $backupDir "manual-backup_$ts.zip"
    $dbFile = Join-Path $root 'server\lawpro_data.json'
    $uploadsDir = Join-Path $root 'server\uploads'
    $items = @()
    if (Test-Path $dbFile) { $items += $dbFile }
    if (Test-Path $uploadsDir) { $items += $uploadsDir }
    if ($items.Count -eq 0) {
      Err 'Nothing to back up - DB and uploads folders are missing!'
      exit 1
    }
    Compress-Archive -Path $items -DestinationPath $out -CompressionLevel Optimal -Force
    $sizeMB = [math]::Round((Get-Item $out).Length / 1MB, 1)
    Ok "Backup created: $out ($sizeMB MB)"
  }

  'remove' {
    Require-Admin
    Write-Host ''
    Write-Host '  WARNING - this will UNINSTALL the LawPro service from Windows.' -ForegroundColor Yellow
    Write-Host '  Your data files (lawpro_data.json, uploads/) will NOT be touched.' -ForegroundColor Yellow
    Write-Host ''
    $confirm = Read-Host '  Type YES to confirm'
    if ($confirm -ne 'YES') { Info 'Cancelled.'; exit 0 }
    Info 'Stopping service...'
    Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    Info 'Removing service registration...'
    if (Test-Path $nssmExe) {
      & $nssmExe remove $serviceName confirm | Out-Null
    } else {
      & sc.exe delete $serviceName | Out-Null
    }
    Ok 'Service removed. Your data is intact.'
  }

  default {
    Write-Host ''
    Write-Host '  LawPro Service Control' -ForegroundColor Magenta
    Write-Host '  ======================' -ForegroundColor Magenta
    Write-Host ''
    Write-Host '  Usage: .\service-control.ps1 <action>' -ForegroundColor Cyan
    Write-Host ''
    Write-Host '  Actions:' -ForegroundColor Yellow
    Write-Host '    status      Show current state + uptime + memory + HTTP check'
    Write-Host '    start       Start the server'
    Write-Host '    stop        Stop the server'
    Write-Host '    restart     Restart (use after code or template changes)'
    Write-Host '    logs        Tail the live log (Ctrl+C to exit)'
    Write-Host '    errors      Show the last 50 error lines'
    Write-Host '    backup      Manual backup of DB + uploads to server\backups\'
    Write-Host '    remove      Uninstall the service (data preserved)'
    Write-Host ''
    Write-Host "  Example: .\service-control.ps1 status" -ForegroundColor White
    Write-Host ''
  }
}
