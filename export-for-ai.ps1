# LawPro - Export-for-AI script
# Creates a clean zip of the codebase, WITHOUT sensitive data:
#   - skips real DB (lawpro_data.json)
#   - skips uploads/ (real client files)
#   - skips node_modules/
#   - skips backups/
# Output: <Desktop>/lawpro-for-ai-<timestamp>.zip

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$timestamp = Get-Date -Format 'yyyy-MM-dd_HHmm'
$out = Join-Path $env:USERPROFILE "Desktop\lawpro-for-ai-$timestamp.zip"
$staging = Join-Path $env:TEMP "lawpro-export-$timestamp"

$include = @(
  'README.md',
  'client',
  'server\index.js',
  'server\package.json',
  'server\package-lock.json',
  'server\fonts',
  'server\templates',
  'server\lawpro_data.SAMPLE.json'
)

$clientExcludes = @('*.bak', '*.tmp', '*.log')

Write-Host "LawPro - Export for AI" -ForegroundColor Cyan
Write-Host "Project root: $root"
Write-Host ""

if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
New-Item -ItemType Directory -Path $staging | Out-Null

Write-Host "Copying files..."
foreach ($item in $include) {
  $src = Join-Path $root $item
  if (-not (Test-Path $src)) {
    Write-Host "  [skip] Missing: $item" -ForegroundColor Yellow
    continue
  }
  $dst = Join-Path $staging $item
  $dstParent = Split-Path -Parent $dst
  if (-not (Test-Path $dstParent)) { New-Item -ItemType Directory -Path $dstParent -Force | Out-Null }
  if (Test-Path $src -PathType Container) {
    Copy-Item -Recurse -Force $src $dst
  } else {
    Copy-Item -Force $src $dst
  }
  Write-Host "  [ok]  $item"
}

Get-ChildItem -Path (Join-Path $staging 'client') -Recurse -Include $clientExcludes -ErrorAction SilentlyContinue | Remove-Item -Force
Write-Host "  [ok]  Cleaned bak/tmp/log files in client"

Write-Host ""
Write-Host "Safety scan - looking for accidentally-included password hashes / JWT secrets..."
$pattern = [regex]'\$2[abxy]\$\d+\$[A-Za-z0-9./]{53}'
$badFiles = @()
Get-ChildItem -Path $staging -Recurse -Include '*.json', '*.env' -ErrorAction SilentlyContinue | ForEach-Object {
  if ($_.Name -eq 'lawpro_data.SAMPLE.json') { return }
  $content = Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue
  if ($content -and $pattern.IsMatch($content)) {
    $badFiles += $_.FullName
  }
}
# Also remove the .jwt_secret file if it got copied (it shouldn't, but be paranoid)
$jwtFile = Join-Path $staging 'server\.jwt_secret'
if (Test-Path $jwtFile) {
  Remove-Item -Force $jwtFile
  Write-Host "  [ok]  Removed .jwt_secret file from staging (per-machine secret)"
}
if ($badFiles.Count -gt 0) {
  Write-Host "FOUND password hashes in:" -ForegroundColor Red
  $badFiles | ForEach-Object { Write-Host "    $_" -ForegroundColor Red }
  Write-Host "Aborting." -ForegroundColor Red
  exit 1
}
Write-Host "  [ok]  No real password hashes found"

Write-Host ""
Write-Host "Creating zip..."
if (Test-Path $out) { Remove-Item -Force $out }
Compress-Archive -Path (Join-Path $staging '*') -DestinationPath $out -CompressionLevel Optimal

Remove-Item -Recurse -Force $staging

$size = (Get-Item $out).Length / 1MB
Write-Host ""
Write-Host "DONE!" -ForegroundColor Green
Write-Host ("   File: " + $out)
Write-Host ("   Size: {0:N1} MB" -f $size)
Write-Host ""
Write-Host "What's inside:"
Write-Host "   - README.md                      (architecture overview for AI)"
Write-Host "   - client/                        (full frontend)"
Write-Host "   - server/index.js                (full backend - single file)"
Write-Host "   - server/package.json            (deps; no node_modules)"
Write-Host "   - server/fonts/                  (Noto Sans Hebrew TTF)"
Write-Host "   - server/templates/              (BL Hagbala PDF)"
Write-Host "   - server/lawpro_data.SAMPLE.json (anonymized DB structure)"
Write-Host ""
Write-Host "What's NOT inside (safe):"
Write-Host "   x Real lawpro_data.json (client PII, password hashes)"
Write-Host "   x uploads/              (real signed documents)"
Write-Host "   x node_modules/         (run 'npm install' on receiving side)"
Write-Host "   x backups/, .env"
Write-Host ""
Write-Host "Now upload this zip to ChatGPT / Gemini / Claude for review."
