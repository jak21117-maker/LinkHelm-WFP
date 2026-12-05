# Verification evidence and remaining gates

## Executed in this workspace (2026-12-05)

Build: MinGW-w64 g++ 16.2.0, CMake "MinGW Makefiles", C++17.
All five Windows targets built successfully.

| Command | Result |
|---|---|
| `exp_selftest.exe` | 12 passed / 0 failed — DNS ID sampling (0..65535 step 97), valid response, SERVFAIL classification, wrong ID, QR/opcode/bounds rejection, redirect-context ABI |
| `relay_policy_test.exe` | 7 passed / 0 failed — config defaults, distinct WFP GUIDs/IOCTLs, redirect magic, backend version |
| `wfp_probe.exe` | read-only; reported `driver: NOT RUNNING (Win32 2)` — expected on a machine without the signed driver |

Android: `./gradlew assembleRelease` succeeded with the local Android SDK
(API 35 / build-tools 35.0.0); the unsigned APK was signed and verified with
the inherited development keystore `ci/debug.keystore` and delivered as
`LinkHelm-WFP-Android-v0.6.0-wfp1.apk`. Phone protocol code was unchanged; only
product name and version were adapted.

Not executed here: any live network test, the WDK driver build, or driver
installation (no WDK and no dedicated test VM in this environment).

## Gates still required on an authorized Windows test machine

| Gate | Pass condition |
|---|---|
| G0 | `socks5_probe.exe` against your phone; a real HTTPS request with a configured client returns complete body and valid certificate |
| G1 | Signed driver loads; authorized app's HTTPS and long download succeed through WFP redirect; auth failure, cancel, half-close and cap rejection all recover |
| G2 | DNS: known domain, NXDOMAIN, short TTL, wrong ID, TCP/UDP DNS and TC cases; verify the reply reaches the caller (currently NOT implemented — expected FAIL until a later milestone) |
| G3 | Ordinary UDP/QUIC echo tests (currently NOT implemented — expected FAIL until a later milestone) |
| G4 | Repeated start/stop, phone disconnect, proxy failure and driver init failure; no LinkHelm WFP filters/callout left behind; DNS/default route/system proxy unchanged |
| G5 | Windows 10/11 x64 signing/HVCI, throughput, p50/p95 latency, CPU/memory/threads versus v0.6.0 under identical load |

## Important interpretation

Self-tests prove protocol helpers and ABI/lifecycle invariants only. They do
not prove that packets are redirected, that DNS resolves, or that the phone
has a working uplink. Do not mark the product "connected successfully" until
G0/G1 actually pass on the target machine.
