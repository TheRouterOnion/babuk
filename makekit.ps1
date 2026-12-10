param([string]$Dest = 'C:\Ransomwares\kit')
$repo = $PSScriptRoot
if (Test-Path $Dest) { Write-Host "dest exists: $Dest"; exit 1 }
robocopy $repo $Dest /E /XD builds payloads x64 .vs .git /XF *.user /NFL /NDL /NJH /NJS /NP | Out-Null
New-Item -ItemType Directory -Force (Join-Path $Dest 'offline-bin') | Out-Null
Copy-Item (Join-Path $repo 'windows\builder\offline-bin\git.cmd') (Join-Path $Dest 'offline-bin') -Force
Copy-Item (Join-Path $repo 'windows\builder\GENERATE.cmd') $Dest -Force
if (Test-Path (Join-Path $repo '..\identity.txt')) { Copy-Item (Join-Path $repo '..\identity.txt') $Dest -Force }
@(
  'KOBOX payload kit',
  '',
  'Requirements: Visual Studio 2022 Build Tools with the v143 C++ toolset on the machine.',
  'Offline by design - the bundled git stub satisfies the build gate and skips push.',
  '',
  '  GENERATE.cmd               prompt for one name',
  '  GENERATE.cmd acme beta     five names in one pass',
  '',
  'Output lands in .\payloads\<name>\ - binaries, keys, run.cmd, hashes, BUILD.txt.',
  'Run a payload from its folder:  run.cmd run   (medium-IL console).'
) | Set-Content (Join-Path $Dest 'README.txt') -Encoding UTF8
Write-Host "kit ready: $Dest"
