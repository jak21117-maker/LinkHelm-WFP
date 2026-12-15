LinkHelm-WFP beta0.2.4 - VM verification quick start
====================================================

0) On the HOST (outside the VM), keep this running:
   HOST_start_fake_phone.bat
   It listens on 192.168.74.1:8080 (SOCKS5), :8081 (HTTP proxy), :1081 (UDP relay).

1) Inside the VM, find the mounted ISO drive and unpack the whole package:

   $d = (Get-PSDrive -PSProvider FileSystem |
         Where-Object { Test-Path (Join-Path $_.Root 'LH_PKG.ZIP') } |
         Select-Object -First 1).Root
   if (-not $d) { throw 'Mount tools022.iso / tools021.iso first.' }
   Expand-Archive -LiteralPath (Join-Path $d 'LH_PKG.ZIP') -DestinationPath 'C:\Users\LinkHelm' -Force
   cd 'C:\Users\LinkHelm'
   Set-ExecutionPolicy -Scope Process Bypass -Force
   dir VM_precheck.ps1, VM_build_driver.ps1, vm_verify.ps1, LinkHelm-WFP.exe

   NOTE: VM_precheck.ps1 / VM_build_driver.ps1 are INSIDE LH_PKG.ZIP.
   The ISO root only carries convenience copies for quick access.

2) Preflight:
   .\VM_precheck.ps1

3) Build + sign the driver (elevated x64 Native Tools prompt), only if WDK is installed:
   powershell -NoProfile -ExecutionPolicy Bypass -File .\VM_build_driver.ps1

4) Acceptance:
   .\vm_verify.ps1 -Cycles 30 -PhoneIp 192.168.74.1
   # quick network-only check:
   .\vm_verify.ps1 -NetOnly -PhoneIp 192.168.74.1

5) Report:
   C:\Users\LinkHelm\vm_verify_report.txt
   If a FAIL remains, send this report + C:\Windows\Minidump\*.dmp + linkhelm.log.
