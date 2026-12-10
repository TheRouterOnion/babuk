param([string[]]$Names, [switch]$Zip)
$kit  = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$root = Join-Path $kit 'payloads'
New-Item -ItemType Directory -Force $root | Out-Null
if (-not $Names -or $Names.Count -eq 0) {
  $n = 1
  do { $c = "company$n"; $n++ } while (Test-Path (Join-Path $root $c))
  $Names = @($c)
}
foreach ($nm in $Names) {
  $safe = ($nm -replace '[^\w\-\.]', '_'); if (-not $safe) { $safe = 'company' }
  $base = $safe; $k = 1
  while (Test-Path (Join-Path $root $safe)) { $k++; $safe = "$base$k" }
  Write-Host ''; Write-Host "=== generating $safe ===" Cyan
  & (Join-Path $PSScriptRoot 'mkpayload.ps1') -Name $safe
  $dir = Join-Path $root $safe
  if ($Zip -and (Test-Path $dir)) { Compress-Archive -Path (Join-Path $dir '*') -DestinationPath (Join-Path $root ($safe + '.zip')) -Force }
}
Write-Host ''; Write-Host 'ready:' Green
Get-ChildItem $root -Directory | Select-Object -ExpandProperty Name
