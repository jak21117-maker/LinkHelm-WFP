# LinkHelm-WFP

An **experimental** Windows branch derived from [LinkHelm](https://github.com/jak21117-maker/LinkHelm) and
[LinkHelm-exp](https://github.com/jak21117-maker/LinkHelm-exp). Instead of a third-party packet-capture DLL/SYS,
it explores a small **self-built Windows Filtering Platform (WFP) kernel callout driver**, while keeping the
original SOCKS5 / DNS / file-transfer user-mode engine and the Android phone host.

> **⚠ Read this before running anything.** This is a research prototype, not a finished product.
> The kernel driver is still under active development and its stability is not guaranteed.
> **Run the WFP mode only inside a disposable virtual machine, or on a secondary system you can afford to reset.**
> Do not run it on your primary work machine. See [SECURITY.md](SECURITY.md) for the full risk notice.
> The `Web (no driver)` mode does not load any kernel driver and is safe to try on a normal machine.

## Repository vs. releases

* `master` keeps the **beta0.1.0** source tree (Windows user-mode engine + WDK callout source + Android app).
* The current **beta0.2.3** Windows binaries, ABI3 driver and test tools are published as a
  [GitHub Release](https://github.com/jak21117-maker/LinkHelm-WFP/releases) asset
  (`LinkHelm-wfp_beta0.2.3-win64.zip`). They come from the r1 source line and are **not** a drop-in
  replacement for the `master` source tree. Build from one consistent tree only.

## How WFP is used here (brief)

[WFP (Windows Filtering Platform)](https://learn.microsoft.com/windows/win32/fwp/windows-filtering-platform-start-page) is
Microsoft's built-in kernel packet-filtering framework, not a third-party component. This project registers a small
**callout driver** at WFP's ALE layers to redirect eligible IPv4 connections and DNS to a local user-mode relay,
which then carries them over the existing SOCKS5 link to the phone. No virtual adapter, route change, or system DNS
change is involved — the app only touches WFP objects it created itself. The callout is the **only** kernel-side
piece; SOCKS5, DNS and the UI stay in user mode.

## What beta0.2.3 does

* **Explicit Connect**: opens the WFP device, verifies ABI3 and the r1 capability, authenticates SOCKS5,
  verifies the upstream CONNECT, then arms a scoped IPv4 capture/re-injection lab session.
* **Web (no driver)**: silently verifies HTTPS through the phone's HTTP proxy (port 8081); no kernel driver,
  no browser launch, no system proxy change.
* The driver is **test-signed** and must be **installed manually** on the machine where it will run —
  see [Driver installation](#driver-installation-you-do-it-yourself) below and the release package README.
* WFP remains an **IPv4, private-link, 120-second scoped capture/re-injection lab**, not a completed
  ALE migration or a proven full-system tunnel. DNS is an explicit loopback forwarder; system DNS is
  never modified. Ordinary UDP/QUIC are not verified in this milestone.

## Driver installation (you do it yourself)

The `.sys` file in the release is **only a file** until you register it as a kernel service on that
machine. Kernel drivers are **per-machine**: installing in a VM does not install it on the host.

```powershell
# Inside the isolated VM, elevated PowerShell:
.\scripts\Install-WfpDriver.ps1 -DriverPath .\wfp\lh_wfp_lab.sys
.\LinkHelmProbe.exe driver        # expect [PASS] WFP ABI3 QUERY
```

If the service is not installed on the current machine, the app reports `error=1060` and tells you to
use Web mode — that is expected, not a bug. Import `wfp/test021.cer` **only** into the isolated test machine.

## Repository layout

```
src/, driver/, shared/   beta0.1.0 Windows user-mode engine + WDK callout + shared ABI
android/                 beta0.1.0 Android phone host (Wi-Fi Direct SOCKS5)
tests/, docs/            protocol / policy tests, migration and verification notes
```

## Building

User mode: C++17, MinGW-w64 or MSVC; no WinDivert DLL/SYS and no WDK headers needed:

```bat
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_CXX_COMPILER=<mingw64>/bin/g++.exe
cmake --build build --parallel
```

Kernel callout: see `driver/linkhelmwfp/README.md` (Visual Studio + matching WDK, signed `.sys`).
For the beta0.2.3 r1 build, use the source line that ships with the Release.

## Verification

`exp_selftest.exe` and `relay_policy_test.exe` need no admin rights or network. `wfp_probe.exe` /
`LinkHelmProbe.exe` are read-only. Release artifacts include SHA-256 checksums.

## License

MIT — derived from LinkHelm-exp (MIT). `simplewall` (GPLv3) was used only as a read-only architectural
reference; none of its source is vendored or linked. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
