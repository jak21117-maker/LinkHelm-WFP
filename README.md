# LinkHelm-WFP

An **experimental** Windows branch derived from [LinkHelm](https://github.com/jak21117-maker/LinkHelm) and
[LinkHelm-exp](https://github.com/jak21117-maker/LinkHelm-exp). Instead of a third-party packet-capture DLL/SYS,
it uses a small **self-built Windows Filtering Platform (WFP) kernel callout driver** for real connect-level
redirection, while keeping the original SOCKS5 / DNS / file-transfer user-mode engine and the Android phone host.

> **⚠ Read this before running anything.** This is a research prototype, not a finished product.
> The WFP mode loads a kernel driver and is still under active development.
> **Run the WFP mode only inside a disposable virtual machine, or on a secondary system you can afford to reset.**
> Do not run it on your primary work machine. See [SECURITY.md](SECURITY.md) for the full risk notice.
> The `Web (no driver)` mode does not load any kernel driver and is safe to try on a normal machine.

## Stability — what was verified (2026-12-16, Windows 11 VM)

v0.3.0 passed an end-to-end acceptance run in an isolated Windows 11 VM:

- **30 consecutive driver load/unload cycles — zero failures**, no kernel bugcheck, no unclean shutdown,
  no crash dumps. **No blue screens and no system-crash risk was observed** during the entire run.
- Full data-plane loop verified with real traffic: kernel connect-redirect → local relay → phone SOCKS5 →
  Internet (`TCP_VERIFIED`); the relay listener was live and the link carried real HTTP traffic.
- SOCKS5 (8080) and web-proxy (8081) phone services both returned real HTTP 200 through the chain.
- This stable build is **more stable than the previous release** — earlier builds could crash occasionally
  under load.

The WFP mode is still experimental and this acceptance was a bounded lab run — the recommendation to use
a VM or a spare machine still stands.

## Repository vs. releases

- `master` carries the v0.3.0 source line (Windows user-mode engine + WFP callout driver + Android app),
  including all hardening verified in the 2026-12-16 acceptance run.
- **v0.3.0** Windows runtime package and matching source snapshot are published as
  [GitHub Release](https://github.com/jak21117-maker/LinkHelm-WFP/releases) assets
  (`LinkHelm-WFP-v0.3.0-win64.zip`, `LinkHelm-WFP-v0.3.0-source.zip`, `SHA256SUMS.txt`).
  Release notes contain the detailed acceptance report and machine requirements.

## How WFP is used here (brief)

[WFP (Windows Filtering Platform)](https://learn.microsoft.com/windows/win32/fwp/windows-filtering-platform-start-page) is
Microsoft's built-in kernel network-filtering framework, not a third-party component. This project registers a small
**callout driver** at WFP's ALE connect-redirect layer: eligible IPv4 connections are redirected in-kernel to a local
user-mode relay, which carries them over the existing authenticated SOCKS5 link to the phone. No virtual adapter,
no route change, no system DNS change — the app only touches WFP objects it created itself. The callout is the
**only** kernel-side piece; SOCKS5, DNS and the UI stay in user mode.

## What v0.3.0 does

- **Real connect-level redirect** — the driver rewrites new IPv4 connection attempts at the ALE connect-redirect
  layer and hands the original destination to the local relay via WFP redirect context — a persistent,
  session-scoped redirect path.
- **Fully self-managed driver service** — no manual `sc create` / install scripts. On Connect the app stages the
  `.sys` next to it, registers the kernel service, starts it, and on Disconnect stops, deletes the service and
  removes the staged copy, leaving the machine exactly as found.
- **DNS loopback forwarder** — DNS is served by an explicit loopback forwarder (127.0.0.1:15353); system DNS
  settings are never modified. Ordinary UDP/QUIC are not verified in this milestone.
- **Web (no driver)**: silently verifies HTTPS through the phone's HTTP proxy (port 8081); no kernel driver,
  no system proxy change.
- **Hardening in v0.3.0** — HVCI-compatible non-executable kernel pools, clean-machine runtime staging,
  least-privilege service access, an explicit driver ABI handshake, 64-bit counters, retryable teardown,
  full dynamic-length paths, and a self-contained (statically linked) executable with no external runtime DLLs.
- The driver is **test-signed** (self-signed certificate shipped in the package). See
  [Self-signing](#self-signing-one-time-per-machine) below.

## Self-signing (one-time, per machine)

The released `.sys` is signed with a self-signed test certificate, so a fresh machine needs a one-time setup
(the certificate `.cer` is included in the release package):

```powershell
# Elevated PowerShell, once per machine (reboot once after this):
bcdedit /set testsigning on

# Import the shipped test certificate into the machine trust stores:
Import-Certificate -FilePath .\LinkHelmTest.cer -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath .\LinkHelmTest.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher

# Then keep LinkHelm-WFP.exe and LinkHelmWfp.sys in the same folder and run the exe as administrator.
```

Machines that have done this once can run the app directly afterwards — no further steps, no reboot.
If **HVCI / Memory Integrity** is enabled, even test-signed drivers are rejected — turn that feature off
(or use a VM with it off). The long-term path to a "double-click and run on any machine" experience is
proper Microsoft signing (WHQL attestation is free via the hardware developer program).

## Phone side

The Windows client pairs with the **LinkHelm-exp Android app** (the same RFC 1929 authenticated SOCKS5 host):
download the APK from the
[LinkHelm-exp releases](https://github.com/jak21117-maker/LinkHelm-exp/releases), start the host service on the
phone, then point the Windows app at the phone's IP and the SOCKS5 credentials it shows.

## Repository layout

```
src/, driver/, shared/   v0.3.0 Windows user-mode engine + WFP callout driver + shared ABI
android/                 Android phone host (Wi-Fi Direct / LAN SOCKS5, RFC 1929)
tests/, docs/            protocol / policy tests, migration and verification notes
```

## Building

User mode: C++17, MinGW-w64 or MSVC; no WinDivert DLL/SYS and no WDK headers needed:

```bat
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_CXX_COMPILER=<mingw64>/bin/g++.exe
cmake --build build --parallel
```

Kernel callout: see `driver/linkhelmwfp/README.md` (VS Build Tools + matching WDK also work with the
direct `cl`/`link` command line shipped in the release notes; the `.sys` must be signed before loading).

## Verification

`exp_selftest.exe` and `relay_policy_test.exe` need no admin rights or network. `wfp_probe.exe` /
`LinkHelmProbe.exe` are read-only. Release artifacts include SHA-256 checksums.

## License

MIT — derived from LinkHelm-exp (MIT). `simplewall` (GPLv3) was used only as a read-only architectural
reference; none of its source is vendored or linked. See [THIRD\_PARTY\_NOTICES.md](THIRD_PARTY_NOTICES.md).
