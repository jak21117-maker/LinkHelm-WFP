# Verification evidence and remaining gates (beta0.2.4, ABI1.1 line)

## Executed in this workspace (2026-12-05)

Build: MinGW-w64 g++ 16.2.0, CMake "MinGW Makefiles", C++17.
All seven Windows targets built successfully.

| Command | Result |
|---|---|
| `exp_selftest.exe` | 12 passed / 0 failed — DNS ID sampling, valid response, SERVFAIL classification, wrong ID, QR/opcode/bounds rejection, redirect-context ABI |
| `relay_policy_test.exe` | 7 passed / 0 failed — config defaults, distinct WFP GUIDs/IOCTLs, redirect magic, ABI version 1.1 |
| `wfp_probe.exe` | read-only stage-classified diagnostics; correctly reports sys file missing / service ImagePath mismatch / device inaccessible on a machine without a signed driver |

Android: 暂不修改 (audit table 8). The wfp1 APK (versionName v0.6.0-wfp,
versionCode 92) remains the current phone deliverable and is re-delivered
unchanged; the phone protocol code is byte-identical to v0.6.0.

Not executed here: any live network test, the WDK driver build, or driver
installation (no WDK and no dedicated test VM in this environment). The
kernel source is statically aligned with the Microsoft Learn contracts
([R1]-[R12]); Gate A must still pass on a driver-capable machine.

## Gates still required on an authorized Windows test machine

| Gate | Pass condition |
|---|---|
| A | WDK build of `driver/linkhelmwfp` (WDM, Fwpkclnt.lib), compliant signing, controlled install, device open/close, GET_STATUS, repeat start/stop |
| B | Phone link: real auth + full HTTPS request; failures classified as local-link vs upstream |
| C | TCP: authorized test app to a fixed target; records/original destination/certificate/bidirectional content verified; failures do not affect other traffic |
| D | DNS: loopback forwarder delivers real replies (`nslookup example.com 127.0.0.1:<port>`); A/AAAA, NXDOMAIN, TC, timeout all behave per the audit's coverage table; transparent system DNS stays out of scope |
| E | Ordinary UDP/QUIC: NOT implemented — expected FAIL (explicitly unverified) |
| F | 30x start/stop soak, phone disconnect, concurrent cancels, crash recovery; no residual LinkHelm filters/callouts; system settings unchanged |

## Important interpretation

Self-tests prove protocol helpers and ABI/lifecycle invariants only. They do
not prove that packets are redirected, that DNS resolves end-to-end, or that
the phone has a working uplink. Do not mark the product "fully connected"
until gates A-D actually pass on the target machine.
