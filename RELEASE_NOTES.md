# beta0.2.4 — real ALE connect-redirect data plane, VM acceptance milestone

Baseline: the r1 source line, building on LinkHelm-exp / LinkHelm-WFP. This is an **experimental
milestone**: the WFP driver loads a kernel callout and is still under active development. Please run
the WFP mode inside an isolated virtual machine or on a secondary system. See the repository README
and SECURITY.md for the full risk notice.

Artifacts: `LinkHelm-WFP-beta0.2.4-win64.zip` (runtime), `LinkHelm-WFP-beta0.2.4-source.zip`
(source snapshot), `SHA256SUMS.txt`.

## Acceptance results (2026-12-15, isolated Windows 11 VM)

This release was verified end-to-end in an isolated Windows 11 virtual machine before publishing:

* **Driver stability** — 30 consecutive load/unload cycles via the service control manager:
  `ok=30 bad=0`. No kernel bugcheck, no unclean-shutdown events, no new crash dumps during or after
  the run. **No blue screens or system-crash risk was observed at any point.**
* **Per-session cleanup** — after each stop the driver's staged runtime directory was empty; the app
  leaves no services or staged files behind.
* **Network link** — the VM reached the Internet directly (baseline), and both phone services passed
  real-traffic probes: SOCKS5 (8080) HTTP 200, web proxy (8081) HTTP 200.
* **End-to-end data plane** — Connect completed all five stages (SOCKS5 auth → egress probe → relay
  listener → WFP callout configuration → engine running), and a real HTTPS request was captured by
  the kernel redirect, relayed through the phone, and returned: `TCP_VERIFIED by flow #1` on the
  first session. DNS ran through the explicit loopback forwarder (127.0.0.1:15353); system DNS was
  never touched.

Compared with beta0.2.3, this build is **noticeably more stable** — the previous release could crash
occasionally under load. The WFP mode remains experimental and this acceptance was a bounded lab
run, so the VM / spare-machine recommendation still stands.

## What changed since beta0.2.3

* **Real ALE connect-redirect** — the driver now rewrites new IPv4 connection attempts at WFP's
  ALE_CONNECT_REDIRECT_V4 layer and hands the original destination to the local relay via the WFP
  redirect context. The old 120-second scoped capture/re-injection lab is gone; redirection is
  persistent and session-scoped.
* **Fully self-managed driver service** — the app stages the `.sys` next to itself, registers and
  starts the kernel service on Connect, and on Disconnect stops it, deletes the service and removes
  the staged copy. No manual `sc create`, no install scripts, nothing written to System32.
* **Connection-gating hardening** — the redirect path now distinguishes first-time connections from
  previously redirected ones by redirect-record presence, preventing redirect loops while keeping
  every fresh connection eligible.
* **Relay compatibility hardening on Windows 11** — the relay's WFP socket IOCTL queries now use a
  single generous-buffer request instead of a two-step size probe, which matches the behaviour of
  SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS / _CONTEXT on current Windows builds.
* **Engine startup-state fix** — the relay engine now starts from a clean stopped state; every
  Connect attempt is evaluated fresh.
* **Self-managed DNS forwarder** — DNS is served on an explicit loopback endpoint (127.0.0.1:15353);
  system DNS settings, routes and proxy are never modified.
* **Unicode-safe SCM path** — service creation uses full Unicode APIs throughout (non-ASCII user
  directories work).

## Runtime machine requirements

* Windows 10 / 11, x64.
* Disk footprint ≈ 2 MB. No Build Tools, no WDK, no Visual Studio — those are only needed to
  *build* the driver, not to run it.
* Administrator rights (kernel service management + WFP engine access).
* **Driver signing is self-signed**, so a fresh machine needs a one-time setup (reboot once):
  1. `bcdedit /set testsigning on`, then reboot.
  2. Import the shipped `LinkHelmTest.cer` into `Cert:\LocalMachine\Root` and
     `Cert:\LocalMachine\TrustedPublisher`.
  3. Keep `LinkHelm-WFP.exe` and `LinkHelmWfp.sys` in the same folder; run the exe as administrator.
  After this one-time setup the app starts directly on that machine with no further steps.
  The production path to zero-setup deployment is proper Microsoft signing (WHQL attestation is
  free via the hardware developer program).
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
