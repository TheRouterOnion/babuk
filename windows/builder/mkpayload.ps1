param(
  [string]$Name = '',
  [switch]$NoBuild,
  [switch]$WithSource
)
$ErrorActionPreference = 'Stop'
$repo  = 'C:\Ransomwares\dev\babuk'
$stage = 'C:\Ransomwares\builds\test'
if (-not $Name) { $Name = 'kobox_' + (Get-Date -Format 'yyyyMMdd_HHmmss') }
$out = Join-Path 'C:\Ransomwares\payloads' $Name
if (Test-Path $out) { Write-Host "already exists: $out"; exit 1 }

if (-not $NoBuild) {
  $env:KOB_BUILT = ''; $env:KOB_RUN = ''
  & (Join-Path $repo 'babuk.ps1') -force
  if ($LASTEXITCODE -ne 0) { Write-Host 'build failed'; exit 1 }
}

New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item (Join-Path $stage '*') $out -Force
foreach ($f in 'prove.ps1', 'run.cmd') { Copy-Item (Join-Path $repo ('windows\builder\' + $f)) $out -Force }
@('e_win.exe', 'd_win.exe') | ForEach-Object { (Get-FileHash (Join-Path $out $_) -Algorithm SHA256).Hash } | Set-Content (Join-Path $out 'PROVEN_HASHES.txt') -Encoding ASCII

$commit = (& git -C $repo rev-parse HEAD)
@(
  "payload : $Name",
  "built   : " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'),
  "commit  : $commit",
  "host    : $env:COMPUTERNAME",
  '',
  'hashes in PROVEN_HASHES.txt are build-time integrity, not proof of a passing run.',
  'execute with:  run.cmd run   (from a medium-IL console in this folder)'
) | Set-Content (Join-Path $out 'BUILD.txt') -Encoding UTF8

if ($WithSource) { tar -a -c -f (Join-Path $out 'source.zip') -C $repo . }

Write-Host ''
Write-Host "payload ready: $out" Green
Get-Content (Join-Path $out 'PROVEN_HASHES.txt') | ForEach-Object { Write-Host "  sha256 $_" }
