<#
.SYNOPSIS
  Preflight check inside the VM before building the WFP driver.
  Run: powershell -NoProfile -ExecutionPolicy Bypass -File VM_precheck.ps1
#>
$ErrorActionPreference = 'Continue'
function Say { param($c, $m) Write-Host $m -ForegroundColor $c }

Say Cyan '=== LinkHelm beta0.2.4 VM preflight ==='

# RAM
$ramGB = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB, 1)
if ($ramGB -ge 8) { Say Green "[PASS] RAM = $ramGB GB (enough for WDK)" }
else { Say Red "[FAIL] RAM = $ramGB GB - WDK build needs >= 8GB. Shut down VM and raise RAM to 8GB." }

# OS
$os = Get-CimInstance Win32_OperatingSystem
Say White "OS: $($os.Caption) build $($os.BuildNumber)"

# network baseline (ASCII-safe: count replies with TTL=)
$ping = ping 223.5.5.5 -n 4 2>&1 | Out-String
if ($ping -match 'TTL=') { Say Green '[PASS] Internet reachable (VM NAT works)' }
else { Say Red '[FAIL] No Internet - fix VMware NAT Service on HOST first' }

# gateway to host
$gw = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
       Where-Object { $_.NextHop -ne '0.0.0.0' } | Select-Object -First 1).NextHop
Say White "Gateway = $gw (host VMnet8 should be 192.168.74.1)"

# fake phone server on host reachable (TCP only: 8080 SOCKS5, 8081 HTTP proxy).
# 1081 is UDP-only for SOCKS5 UDP ASSOCIATE, so a TCP probe there would always fail.
foreach ($port in 8080, 8081) {
  $r = Test-NetConnection -ComputerName 192.168.74.1 -Port $port -InformationLevel Quiet -WarningAction SilentlyContinue
  if ($r) { Say Green "[PASS] HOST fake-phone TCP $port reachable" }
  else { Say Red "[FAIL] HOST fake-phone TCP $port NOT reachable - run HOST_start_fake_phone.bat on the HOST" }
}

# VS / WDK
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $vswhere) {
  $vs = & $vswhere -latest -property installationPath 2>$null
  if ($vs) { Say Green "VS found: $vs" } else { Say Red 'VS not found' }
} else { Say Red 'vswhere.exe missing - Visual Studio not installed' }

$km = $null
Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\Include','E:\Windows Kits\10\Include' -Directory -ErrorAction SilentlyContinue |
  ForEach-Object { if (Test-Path (Join-Path $_.FullName 'km')) { $km = Join-Path $_.FullName 'km' } }
if ($km) { Say Green "WDK kernel headers found: $km" }
else { Say Red 'WDK NOT installed (no Include\<ver>\km) - install Windows Driver Kit matching SDK 10.0.26100' }

# testsigning
$ts = & bcdedit /get testsigning 2>&1 | Out-String
if ($ts -match 'Yes') { Say Green '[PASS] test signing ON' }
else { Say Yellow '[WARN] test signing OFF - run: bcdedit /set testsigning on ; reboot' }

Say White 'Done. If all PASS except driver build, run VM_build_driver.ps1 in an elevated x64 Native Tools prompt.'
