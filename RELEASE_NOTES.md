# beta0.2.3 — ABI3 capability-gating and diagnostics milestone

Baseline: the r1 source line, building on LinkHelm-exp / LinkHelm-WFP. This is an **experimental
milestone**: the WFP driver is still under active development, and its stability is not yet at a level
we would call production-ready. Please run the WFP mode inside an isolated virtual machine or on a
secondary system. See the repository README and SECURITY.md for the full risk notice.

Artifact: `LinkHelm-wfp_beta0.2.3-win64.zip` (SHA-256 manifest included).

## Highlights in this release

* **ABI3 service/device startup repair** — the app now opens the global device and starts an
  already-installed, signed, demand-start driver service when the device is not yet present.
* **r1 capability gating** — an explicit capability check deliberately rejects older SYS builds,
  so an EXE/SYS mismatch fails closed instead of silently misbehaving.
* **Bounded injection lifecycle** — reinforcement of the capture/re-injection path with bounded,
  scoped sessions.
* **Explicit driver install/uninstall** — separate administrator scripts register and remove the
  kernel service; the app itself never installs services or changes signing policy.
* **Clearer driver-missing diagnostics** — when the local driver service is absent, the log now
  states that the WFP mode requires a machine where the driver has been installed and that Web mode
  remains available, instead of a generic installation hint.
* **Silent Web probe** — the no-driver mode verifies proxy HTTPS quietly without launching a browser.
* **Same-tree rebuild** — the Windows EXE, probe and SYS are rebuilt from one consistent source line;
  ABI stays at 3.
* **Local regression checks** — host-side unit and source-audit checks pass; see `TEST_RESULTS.txt`.

## Status and known limitations

* WFP is an **IPv4, private-link, 120-second scoped capture/re-injection lab**, not a completed ALE
  migration or a verified full-system tunnel.
* The driver is **test-signed** and intended for isolated lab machines only. A production build would
  require proper signing and broader validation.
* Driver stability is still being improved. Use a recoverable test environment and keep snapshots.
* DNS uses an explicit loopback forwarder; system DNS settings are never changed. Ordinary UDP/QUIC
  are not verified in this milestone.
* Kernel objects live in a dynamic session and are scoped to this product; the app does not create a
  virtual adapter or modify routes, system proxy, or other products' firewall rules.

## Verification and next steps

`LinkHelmProbe.exe driver` performs a read-only ABI3 capability check. In an isolated VM where the
test-signed driver has been installed, this check reports `PASS`. End-to-end phone/WFP forwarding and
long-duration stability runs are tracked in `WINDOWS_ACCEPTANCE.md` and remain active work.

For build and acceptance details, see `SOURCE_CHANGES.md`, `WINDOWS_ACCEPTANCE.md`, and
`TEST_RESULTS.txt` in the release package.
