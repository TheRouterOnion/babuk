param(
  [string]$Base = 'victim',
  [switch]$WithSource
)
$root = 'C:\Ransomwares\payloads'
New-Item -ItemType Directory -Force $root | Out-Null
$n = 1
Get-ChildItem $root -Directory -ErrorAction SilentlyContinue |
  Where-Object { $_.Name -match ('^' + [regex]::Escape($Base) + '(\d+)$') } |
  ForEach-Object { $k = [int]($_.Name -replace ('^' + [regex]::Escape($Base)), ''); if ($k -ge $n) { $n = $k + 1 } }
$name = "$Base$n"
Write-Host "generating $name" Cyan
& (Join-Path $PSScriptRoot 'mkpayload.ps1') -Name $name -WithSource:$WithSource
if (Test-Path (Join-Path $root $name)) { Start-Process explorer (Join-Path $root $name) }
