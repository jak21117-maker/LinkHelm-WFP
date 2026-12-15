<#
.SYNOPSIS
  LinkHelm-WFP beta0.2.4 VM acceptance: driver stability (no BSOD) + real network.
.DESCRIPTION
  RUN INSIDE AN ISOLATED VM ONLY, AS ADMINISTRATOR. Never on the host.
  Phase 1: load/unload the driver N times, verify clean STOP and no bugcheck events.
  Phase 2: verify phone SOCKS5/HTTP reachability and real Internet through Web mode.
.PARAMETER Cycles      Number of driver load/unload iterations (default 30; 0 skips).
.PARAMETER PhoneIp     Phone IP for service probes. Wi-Fi Direct GO is usually 192.168.49.1.
.PARAMETER NetOnly     Skip driver phase, only check network/phone reachability.
.PARAMETER SkipNet     Skip network phase, only stress the driver.
.EXAMPLE
  .\vm_verify.ps1 -Cycles 30 -PhoneIp 192.168.49.1
  .\vm_verify.ps1 -NetOnly -PhoneIp 10.33.37.83
#>
[CmdletBinding()]
param(
    [int]$Cycles = 30,
    [string]$PhoneIp = '192.168.49.1',
    [switch]$NetOnly,
    [switch]$SkipNet
)

$ErrorActionPreference = 'Continue'
$SVC = 'LinkHelmWfp'
$SYS = Join-Path $PSScriptRoot 'LinkHelmWfp.sys'
$RT  = Join-Path $PSScriptRoot 'LinkHelmRuntime'
$Log = Join-Path $PSScriptRoot 'vm_verify_report.txt'

# ---- admin check ---------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host '[FAIL] Run this script as ADMINISTRATOR.' -ForegroundColor Red; exit 1 }

$results = New-Object System.Collections.Generic.List[string]
function Say { param($c='White',[string]$m) Write-Host $m -ForegroundColor $c; $script:results.Add($m) | Out-Null }
function Hdr { param([string]$m) Write-Host ''; Say Cyan ("=== " + $m + " ===") }

Say White "LinkHelm-WFP beta0.2.4 VM acceptance  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Say White "VM: $((Get-CimInstance Win32_ComputerSystem).Model)  |  ScriptDir: $PSScriptRoot"

# snapshot bugcheck baseline before any driver work
$preBugs = @(Get-WinEvent -FilterHashtable @{LogName='System';Id=1001,6008} -MaxEvents 50 -ErrorAction SilentlyContinue)
Say Gray ("Bugcheck baseline events: " + $preBugs.Count)

# =========================================================================
# PHASE 1 - DRIVER STABILITY
# =========================================================================
if (-not $NetOnly) {
    Hdr 'PHASE 1: driver load/unload stability (no BSOD)'
    if (-not (Test-Path $SYS)) {
        Say Red "[FAIL] $SYS not found. Build+sign LinkHelmWfp.sys in the VM first (see docs/VM_DEBUG.md step 1)."
        Say Red '        Skipping driver phase.'
    } else {
        # clean any leftover from a crashed prior session
        $existing = Get-Service -Name $SVC -ErrorAction SilentlyContinue
        if ($existing) {
            Say Yellow "Service $SVC already exists - removing stale instance first."
            sc.exe stop $SVC 2>&1 | Out-Null
            sc.exe delete $SVC 2>&1 | Out-Null
            Start-Sleep -Seconds 1
        }

        $ok = 0; $bad = 0
        for ($i = 1; $i -le $Cycles; $i++) {
            # PS 5.1 native-arg quoting: embedded quotes become \" and sc.exe
            # then reports error 123 (invalid name). Path has no spaces — pass
            # binPath unquoted.
            $create = sc.exe create $SVC type= kernel start= demand binPath= $SYS
            if ($LASTEXITCODE -ne 0) { Say Red "cycle $i : create failed -> $create"; $bad++; continue }
            $start = sc.exe start $SVC 2>&1
            if ($LASTEXITCODE -ne 0) {
                # 577 = unsigned / signature policy; 127 = path not found; 1058 = disabled
                Say Red "cycle $i : START FAILED (exit=$LASTEXITCODE) -> $start"
                Say Yellow '        Common causes: 577=unsigned (run bcdedit testsigning on + reboot), 127=bad binPath, 1058=disabled.'
                sc.exe delete $SVC 2>&1 | Out-Null
                $bad++; break
            }
            Start-Sleep -Milliseconds 200
            $q = sc.exe query $SVC 2>&1 | Out-String
            if ($q -match 'RUNNING') { $ok++ } else { Say Red "cycle $i : service not RUNNING after start"; $bad++ }
            sc.exe stop $SVC 2>&1 | Out-Null
            Start-Sleep -Milliseconds 400
            $q2 = sc.exe query $SVC 2>&1 | Out-String
            if ($q2 -notmatch 'STOPPED') { Say Red "cycle $i : service did not reach STOPPED (ref leak?)"; $bad++ }
            sc.exe delete $SVC 2>&1 | Out-Null
            if ($i % 10 -eq 0) { Say Gray "  ... $i / $Cycles cycles done (ok=$ok bad=$bad)" }
        }
        Say White "Driver cycles: ok=$ok bad=$bad"
        if ($bad -eq 0 -and $ok -gt 0) { Say Green '[PASS] driver load/unload clean' }
        else { Say Red '[FAIL] driver cycles had errors' }

        # post-cycle bugcheck scan
        Start-Sleep -Seconds 2
        $postBugs = @(Get-WinEvent -FilterHashtable @{LogName='System';Id=1001,6008} -MaxEvents 50 -ErrorAction SilentlyContinue)
        $preTimes = @($preBugs | ForEach-Object { $_.TimeCreated })
        $newBugs = @($postBugs | Where-Object { $preTimes -notcontains $_.TimeCreated })
        $dumps = @(Get-ChildItem (Join-Path $env:WINDIR 'Minidump') -Filter *.dmp -ErrorAction SilentlyContinue)
        if ($newBugs.Count -eq 0) { Say Green '[PASS] no new bugcheck/unclean-shutdown events' }
        else { Say Red ("[FAIL] " + $newBugs.Count + " new bugcheck events - inspect Minidump / WinDbg !analyze -v") }
        Say Gray ("Minidump files present: " + $dumps.Count)

        # staged-dir cleanup check
        $left = @(Get-ChildItem $RT -Recurse -File -ErrorAction SilentlyContinue)
        if ($left.Count -eq 0) { Say Green '[PASS] LinkHelmRuntime staged dir empty (exit cleanup OK)' }
        else { Say Yellow ("[WARN] " + $left.Count + " file(s) left in LinkHelmRuntime (may be from a crashed run)") }
    }
} else {
    Hdr 'PHASE 1: SKIPPED (-NetOnly)'
}

# =========================================================================
# PHASE 2 - REAL NETWORK
# =========================================================================
if (-not $SkipNet) {
    Hdr 'PHASE 2: real network / phone service reachability'

    # 2a baseline internet (VM NIC itself)
    $gw = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
           Where-Object { $_.NextHop -ne '0.0.0.0' } | Select-Object -First 1).NextHop
    Say White "Default gateway: $gw"
    $pingExt = ping 223.5.5.5 -n 4 2>&1 | Out-String
    if ($pingExt -match 'TTL=') { Say Green '[PASS] VM baseline Internet reachable (ping 223.5.5.5)' }
    else { Say Red '[FAIL] VM has no baseline Internet - fix VM NIC (bridged/NAT) BEFORE testing LinkHelm'; Say Gray $pingExt }

    # 2b phone services
    Say White "Probing phone $PhoneIp ... (Wi-Fi Direct GO is usually 192.168.49.1; lab fake phone is 192.168.74.1)"
    foreach ($port in 8080, 8081) {
        $r = Test-NetConnection -ComputerName $PhoneIp -Port $port -InformationLevel Quiet -WarningAction SilentlyContinue
        if ($r) { Say Green "[PASS] phone $PhoneIp`:$port reachable" }
        else {
            Say Red "[FAIL] phone $PhoneIp`:$port NOT reachable"
            Say Yellow '        Phone must run LinkHelm HostService, or on the HOST run HOST_start_fake_phone.bat.'
        }
    }

    # 2b-2: data plane through SOCKS5 (8080) - same upstream the WFP relay uses
    $p8080 = Test-NetConnection -ComputerName $PhoneIp -Port 8080 -InformationLevel Quiet -WarningAction SilentlyContinue
    if ($p8080) {
        $r = & curl.exe -x "socks5h://${PhoneIp}:8080" -s -m 15 -o NUL -w '%{http_code}' https://www.baidu.com 2>&1
        if ("$r" -match '^2\d\d$') { Say Green "[PASS] SOCKS5 upstream works (HTTP $r via phone 8080)" }
        else { Say Red "[FAIL] SOCKS5 upstream returned '$r'" }
    } else {
        Say Yellow '[SKIP] SOCKS5 upstream test - phone 8080 not reachable.'
    }

    # 2c Web mode through phone HTTP proxy (8081)
    $p8081 = Test-NetConnection -ComputerName $PhoneIp -Port 8081 -InformationLevel Quiet -WarningAction SilentlyContinue
    if ($p8081) {
        $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        $orig = Get-ItemProperty $key
        Say Gray ("Saved proxy: Enable=$($orig.ProxyEnable) Server=$($orig.ProxyServer)")
        try {
            Set-ItemProperty $key ProxyEnable 1
            Set-ItemProperty $key ProxyServer "http=$($PhoneIp):8081;https=$($PhoneIp):8081"
            $r = & curl.exe -x "http://${PhoneIp}:8081" -s -m 15 -o NUL -w '%{http_code}' https://www.baidu.com 2>&1
            if ("$r" -match '^2\d\d$') { Say Green "[PASS] Web mode proxy works (HTTP $r via phone 8081)" }
            else { Say Red "[FAIL] Web mode proxy returned '$r'" }
        } finally {
            Set-ItemProperty $key ProxyEnable $orig.ProxyEnable
            if ($orig.ProxyServer) { Set-ItemProperty $key ProxyServer $orig.ProxyServer }
            else { Remove-ItemProperty $key ProxyServer -ErrorAction SilentlyContinue }
            Say Gray ('Proxy restored.')
        }
    } else {
        Say Yellow '[SKIP] Web mode proxy test - phone 8081 not reachable.'
    }

    # 2d relay port hint
    $relay = netstat -ano 2>&1 | Select-String ':18108'
    if ($relay) { Say Green '[INFO] relay port 18108 is listening (WFP engine running)'; $relay | ForEach-Object { Say Gray $_.Line } }
    else { Say Yellow '[INFO] relay port 18108 not listening (WFP engine not connected - run the EXE and click Connect)' }
} else {
    Hdr 'PHASE 2: SKIPPED (-SkipNet)'
}

# ---- summary -------------------------------------------------------------
Hdr 'SUMMARY'
Say White 'See linkhelm.log next to LinkHelm-WFP.exe for data-plane detail.'
Say White 'For any FAIL: capture C:\Windows\Minidump\*.dmp + linkhelm.log, report back.'
$results | Out-File -FilePath $Log -Encoding utf8
Write-Host "`nReport written to $Log" -ForegroundColor DarkGray
