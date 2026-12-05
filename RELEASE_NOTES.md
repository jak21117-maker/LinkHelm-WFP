# v0.6.0-wfp1 — first WFP milestone

Baseline: frozen LinkHelm-exp v0.6.0 (source zip SHA-256
`1e31ae98f3976fa6d6ef3d398edfca78b86e6da28b1ab697ebbb498861a3eff4`).

## Changed

* Removed `windivert/` (DLL, SYS, header) and all WinDivert runtime calls,
  capture loop, packet injection, NAT reflection tables and the WinDivert probe.
* Added independent WFP connect-redirect backend:
  * `driver/linkhelmwfp` – WDK callout at `FWPS_LAYER_ALE_CONNECT_REDIRECT_V4`;
  * `src/wfp_backend.cpp` – dynamic BFE session, provider/sublayer/callout/filter
    with transaction and reverse-order cleanup;
  * `src/wfp_driver.cpp` – service/device control for the kernel callout.
* Added redirect-context contract in `shared/linkhelm_wfp.h`; the relay
  recovers the original IPv4 destination with
  `SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT` and sets redirect records on the
  SOCKS5 socket with `SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS`.
* Kept the v0.6.0 SOCKS5 client, protocol helpers, UI layout, file transfer and
  Android host. Android changes are product-level only (name/version/status).
* GUI now reports real capability: TCP taken over; DNS/UDP unverified.

## Not included

* No DNS interception, no ordinary UDP/QUIC transparent path.
* No signed `.sys` binary (WDK not available in the build environment).
* No anti-cheat bypass, no system firewall/route/proxy modification.

## Required before use

Install/sign `LinkHelmWfp.sys`, keep it beside `LinkHelmWFP.exe`, run as
administrator, and complete the gates in `docs/TEST_EVIDENCE.md` on an
authorized test machine.
