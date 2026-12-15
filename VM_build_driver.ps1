<#
.SYNOPSIS
  Build + self-sign the beta0.2.4 WFP driver INSIDE THE VM, then load it once.
.DESCRIPTION
  Prereqs (one time, in the VM):
    1) VM RAM >= 8GB (4GB will OOM the WDK compiler).
    2) Visual Studio 2026 with "Desktop development with C++".
    3) Windows Driver Kit (WDK) matching the installed SDK (10.0.26100.x).
    4) test signing on + HVCI off, then reboot (see docs/VM_DEBUG.md section 0).
  Run from an ELEVATED "x64 Native Tools Command Prompt for VS2026":
     powershell -NoProfile -ExecutionPolicy Bypass -File VM_build_driver.ps1
#>
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$drv  = Join-Path $root 'driver\linkhelmwfp'
$sysBuilt = Join-Path $drv 'linkhelmwfp.sys'
$sysDest  = Join-Path $root 'LinkHelmWfp.sys'

function Step($n, $msg) { Write-Host "`n===== STEP $n : $msg =====" -ForegroundColor Cyan }

# admin check
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host '[FAIL] Run as ADMINISTRATOR.' -ForegroundColor Red; exit 1 }

Step 1 'locate MSBuild (VS2026)'
$msbuild = $null
$cands = @()
$vsWhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $vsWhere) {
  $inst = & $vsWhere -latest -property installationPath 2>$null
  if ($inst) { $cands += (Join-Path $inst 'MSBuild\Current\Bin\MSBuild.exe') }
}
$cands += 'C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe'
foreach ($c in $cands) { if (Test-Path $c) { $msbuild = $c; break } }
if (-not $msbuild) { Write-Host "[FAIL] MSBuild not found. Install VS with C++ workload." -ForegroundColor Red; exit 1 }
Write-Host "MSBuild = $msbuild"

Step 2 'build driver (WDK WindowsKernelModeDriver10.0)'
Push-Location $drv
& $msbuild linkhelmwfp.vcxproj /p:Configuration=Release /p:Platform=x64 /t:Rebuild
$ec = $LASTEXITCODE
Pop-Location
if ($ec -ne 0) { Write-Host "[FAIL] driver build failed (exit=$ec). /W4+WarnAsError is on - fix any warning." -ForegroundColor Red; exit 1 }
if (-not (Test-Path $sysBuilt)) { Write-Host "[FAIL] build reported success but $sysBuilt missing." -ForegroundColor Red; exit 1 }
Write-Host "Built: $sysBuilt ($([math]::Round((Get-Item $sysBuilt).Length/1KB)) KB)"

Step 3 'create self-signed test certificate + sign driver'
$certName = 'CN=LinkHelmTest'
$cer = Join-Path $root 'LinkHelmTest.cer'
$pfx = Join-Path $root 'LinkHelmTest.pfx'
$pvk = Join-Path $root 'LinkHelmTest.pvk'
# Use PowerShell certificate API (no makecert dependency, works on modern SDK)
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $certName `
  -KeyUsage DigitalSignature -CertStoreLocation 'Cert:\CurrentUser\My' `
  -NotAfter (Get-Date).AddYears(3)
$pwd = ConvertTo-SecureString -String 'linkhelm' -Force -AsPlainText
Export-PfxCertificate -Cert $cert -FilePath $pfx -Password $pwd | Out-Null
Export-Certificate -Cert $cert -FilePath $cer | Out-Null
$signtool = $null
foreach ($sp in @(
  "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe",
  'E:\Windows Kits\10\bin\*\x64\signtool.exe'
)) {
  $f = Get-ChildItem $sp -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
  if ($f) { $signtool = $f.FullName; break }
}
if (-not $signtool) { Write-Host '[FAIL] signtool.exe not found (part of WDK/SDK bin).' -ForegroundColor Red; exit 1 }
& $signtool sign /f $pfx /p linkhelm /fd sha256 /tr http://timestamp.digicert.com /td sha256 $sysBuilt
if ($LASTEXITCODE -ne 0) {
  Write-Host '[WARN] timestamp server failed; retry without timestamp (offline VM OK).' -ForegroundColor Yellow
  & $signtool sign /f $pfx /p linkhelm /fd sha256 $sysBuilt
  if ($LASTEXITCODE -ne 0) { Write-Host '[FAIL] signing failed.' -ForegroundColor Red; exit 1 }
}
Write-Host 'Signed OK'

Step 4 'place driver where the EXE/verify script expects it'
Copy-Item $sysBuilt $sysDest -Force
Write-Host "Placed: $sysDest"

Step 5 'verify testsigning is on (else driver load gives 577)'
$ts = & bcdedit /get testsigning 2>&1 | Out-String
Write-Host "bcdedit testsigning: $($ts.Trim())"
if ($ts -notmatch 'Yes') {
  Write-Host '[WARN] test signing is OFF. Run: bcdedit /set testsigning on  then REBOOT, then re-run this script.' -ForegroundColor Yellow
}

Write-Host "`n[DONE] Driver built+signed at $sysDest" -ForegroundColor Green
Write-Host 'Next: run  .\vm_verify.ps1 -Cycles 30 -PhoneIp 192.168.74.1' -ForegroundColor Green
Write-Host '      (with HOST_start_fake_phone.bat running on the host)' -ForegroundColor Green
