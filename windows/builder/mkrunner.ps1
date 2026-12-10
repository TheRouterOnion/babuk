param([Parameter(Mandatory=$true)][string]$Dir)
if (-not (Test-Path $Dir)) { Write-Host "no such dir: $Dir"; exit 1 }
foreach ($f in 'prove.ps1', 'run.cmd') { Copy-Item (Join-Path $PSScriptRoot $f) $Dir -Force }
@('e_win.exe', 'd_win.exe') | ForEach-Object { (Get-FileHash (Join-Path $Dir $_) -Algorithm SHA256).Hash } | Set-Content (Join-Path $Dir 'PROVEN_HASHES.txt') -Encoding ASCII
Write-Host "runner stamped into $Dir"
