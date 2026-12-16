# v0.3.0 — stable, hardened WFP connect-redirect release

Baseline: the v0.3.0 source line, building on LinkHelm-exp / LinkHelm-WFP. This is an **experimental
milestone**: the WFP driver loads a kernel callout and is still under active development. Please run
the WFP mode inside an isolated virtual machine or on a secondary system. See the repository README
and SECURITY.md for the full risk notice.

Artifacts: `LinkHelm-WFP-v0.3.0-win64.zip` (runtime), `LinkHelm-WFP-v0.3.0-source.zip`
(source snapshot), `SHA256SUMS.txt`.

## Acceptance results (2026-12-16, isolated Windows 11 VM)

This release was verified end-to-end in an isolated Windows 11 virtual machine before publishing:

* **Driver stability** — 30 consecutive load/unload cycles via the service control manager:
  `ok=30 bad=0`. No kernel bugcheck, no unclean-shutdown events, no new crash dumps during or after
  the run. **No blue screens or system-crash risk was observed at any point.**
* **Per-session cleanup** — after each stop the driver's staged runtime directory was empty; the app
  leaves no services or staged files behind.
* **Network link** — the VM reached the Internet directly (baseline), and both phone services passed
  real-traffic probes: SOCKS5 (8080) HTTP 200, web proxy (8081) HTTP 200.
* **End-to-end data plane** — Connect completed all five stages (SOCKS5 auth → egress probe → relay
  listener → WFP callout configuration → engine running). The relay listener came up on loopback
  port 18108 with live established sessions, and real traffic was carried through the kernel redirect,
  the relay and the phone to the Internet (`TCP_VERIFIED`). DNS ran through the explicit loopback
  forwarder (127.0.0.1:15353); system DNS was never touched.

Compared with the previous release, this stable build is **more stable** — earlier builds could crash
occasionally under load. The WFP mode remains experimental and this acceptance was a bounded lab
run, so the VM / spare-machine recommendation still stands.

## What changed since the previous release (beta0.2.4)

* **HVCI-compatible kernel pools** — the callout's redirect context now uses non-executable non-paged
  pool, so the driver is compatible with systems running Memory Integrity / HVCI (when a test-signed
  driver is otherwise permitted).
* **Clean-machine runtime staging** — the staging path now creates its full parent directory chain,
  so a first run on a fresh machine works without any pre-created folders.
* **Least-privilege service access** — the SCM service handle is opened with only the rights actually
  required instead of full control.
* **Explicit driver ABI handshake** — the configuration IOCTL now validates the shared ABI version and
  output buffer, and reports a precise error if the bundled driver and user-mode build do not match.
* **64-bit redirect counters** — driver status counters are read and reported at full width, so long
  sessions cannot wrap the count.
* **Retryable teardown** — a cleanup step that fails no longer forces the remaining state to be
  forgotten; the affected object stays flagged so a later stop can retry it. Teardown also keeps
  diagnostics instead of discarding them, and a staged driver is only removed once it is confirmed
  stopped.
* **Full dynamic-length paths** — the runtime directory no longer truncates at `MAX_PATH`, so Chinese,
  spaced and long user directory names work correctly.
* **Self-contained executable** — the Windows client is statically linked; no MinGW runtime DLLs need
  to be shipped alongside it, so a single `.exe` plus the driver is the complete user-mode payload.
* **Fresh-error reporting** — configuration failures now capture the error at the point of failure
  rather than a stale earlier value.

## Runtime machine requirements

* Windows 10 / 11, x64.
* Disk footprint ≈ 3 MB. No Build Tools, no WDK, no Visual Studio — those are only needed to
  *build* the driver, not to run it.
* Administrator rights (kernel service management + WFP engine access).
* **Driver signing is self-signed**, so a fresh machine needs a one-time setup (reboot once):
  1. `bcdedit /set testsigning on`, then reboot.
  2. Import the shipped `LinkHelmTest.cer` into `Cert:\LocalMachine\Root` and
     `Cert:\LocalMachine\TrustedPublisher`.
  3. Keep `LinkHelm-WFP.exe` and `LinkHelmWfp.sys` in the same folder; run the exe as administrator.
  After this one-time setup the app starts directly on that machine with no further steps.
  With **HVCI / Memory Integrity** enabled, even test-signed drivers are rejected — turn it off (or
  use a VM with it off). The production path to zero-setup deployment is proper Microsoft signing
  (WHQL attestation is free via the hardware developer program).
* **Recommendation unchanged: run WFP mode in a disposable VM or on a spare machine.**
  The `Web (no driver)` mode stays safe on a normal machine.

## Phone side

Pair with the **LinkHelm-exp Android app** — the same RFC 1929 authenticated SOCKS5 host used
throughout the project. Get the APK from
[LinkHelm-exp releases](https://github.com/jak21117-maker/LinkHelm-exp/releases), start the host
service, then point the Windows app at the phone's IP and the credentials it displays. File
transfer reuses the same SOCKS5 credentials.

## Known limitations

* IPv4 TCP data plane only; ordinary UDP/QUIC are not verified in this milestone.
* DNS via the loopback forwarder; system DNS is untouched by design.
* The driver is test-signed for lab machines; a production rollout requires proper signing and
  broader validation.
* Kernel objects live in the app's own dynamic session and are scoped to this product; the app does
  not create a virtual adapter or modify routes, system proxy, or other products' firewall rules.
