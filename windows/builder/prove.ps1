# KOBOX proving runner - generated alongside the artifacts, do not hand-edit
param(
  [ValidateSet('stage','run')][string]$Stage = 'run',
  [string]$Target = 'C:\test-build',
  [int]$Timeout = 900,
  [int]$Settle = 8
)
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:fail = 0
function Say($m, $c = 'Gray') { Write-Host $m -ForegroundColor $c }
function Chk($name, $cond) { if ($cond) { Say "PASS  $name" Green } else { Say "FAIL  $name" Red; $script:fail++ } }

Say "== KOBOX runner : $Stage ==" Cyan

$hfile = Join-Path $here 'PROVEN_HASHES.txt'
if (-not (Test-Path $hfile)) { Say 'PROVEN_HASHES.txt missing' Red; exit 2 }
$exp = @{}
Get-Content $hfile | ForEach-Object { if ($_.Trim()) { $exp[$_.Trim()] = $true } }
foreach ($f in 'e_win.exe', 'd_win.exe') {
  $p = Join-Path $here $f
  if (-not (Test-Path $p)) { Say "missing $f" Red; exit 2 }
  $h = (Get-FileHash $p -Algorithm SHA256).Hash
  if (-not $exp.ContainsKey($h)) { Say "hash mismatch $f : $h" Red; exit 2 }
  Say "hash ok $f" Green
}

if (Test-Path 'C:\ProgramData\WpnUserSvc_add7da') { Say 'WARN WpnUserSvc_add7da present - VM not reverted' Yellow }
else { Say 'clean base ok' Green }
if (whoami /groups | Select-String 'S-1-16-12288') { Say 'WARN elevated - launch from a medium console' Yellow }
else { Say 'medium IL ok' Green }

New-Item -ItemType Directory -Force $Target | Out-Null
foreach ($f in 'e_win.exe', 'd_win.exe') {
  Copy-Item (Join-Path $here $f) $Target -Force
  $h = (Get-FileHash (Join-Path $Target $f) -Algorithm SHA256).Hash
  if (-not $exp.ContainsKey($h)) { Say "copy mismatch $f" Red; exit 2 }
}
Say "staged to $Target" Green

$sw = [Diagnostics.Stopwatch]::StartNew()
Start-Process -FilePath (Join-Path $Target 'e_win.exe') -ArgumentList '-Stage', $Stage -WorkingDirectory $Target
Say 'fired non-elevated' Cyan
Start-Sleep 2
while ((Get-Process e_win -ErrorAction SilentlyContinue) -and $sw.Elapsed.TotalSeconds -lt $Timeout) { Start-Sleep 2 }
Say ('settled after {0:N0}s' -f $sw.Elapsed.TotalSeconds) Gray
Start-Sleep $Settle

$keys = 'ms-settings', 'ComputerDefaults', 'Folder', 'mscfile', 'AppX82a6gwre4fdg3bt635tn5ctqj3hd3we'
Chk 'keys cleaned' (-not ($keys | Where-Object { Test-Path "HKCU:\Software\Classes\$_\Shell\Open\command" }))
if ($Stage -eq 'run') {
  Chk 'no doubled suffix' (-not (Get-ChildItem $env:USERPROFILE -Recurse -Depth 4 -Filter *.kobox*.kobox* -ErrorAction SilentlyContinue))
  Chk 'done marker' (Test-Path 'C:\ProgramData\WpnUserSvc_add7da\.done')
  Chk 'payload copy' (Test-Path 'C:\ProgramData\WpnUserSvc_add7da\WpnUserSvc_add7da.exe')
  Chk 'note' (Test-Path 'C:\SECURITY_NOTICE.txt')
  Chk 'wmi consumer' ([bool](Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue))
  Chk 'ifeo sethc' ([bool](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe' -Name Debugger -ErrorAction SilentlyContinue))
}

if ($script:fail) { Say "== $script:fail failure(s) ==" Red } else { Say '== all checks passed ==' Green }
exit $script:fail
