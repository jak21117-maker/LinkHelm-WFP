# beta0.1.0 — connectivity-repair milestone

Baseline: frozen **LinkHelm-exp v0.6.0** full source; only WinDivert is
retired. The wfp1 approach of deleting engine code was wrong (audit: engine
had been cut 3217 -> 556 lines); beta0.1.0 restores the missing core and
adapts it to WFP.

Source: LinkHelm_WFP_v0.6.0-wfp1_connectivity_audit.docx
(https://github.com/jak21117-maker/LinkHelm-WFP tree `beta0.1.0`).

## What changed versus wfp1

### driver.c (kernel, rewritten — audit tables 3/4)
All 9 WDK-contract defects fixed: native SOCKADDR_STORAGE accessors (no
custom sockaddr), FWPS_CALLOUT_NOTIFY_FN1 NTSTATUS signature,
FwpsQueryConnectionRedirectState0 real 3-arg enum contract,
FwpsAcquireWritableLayerDataPointer0 with filter->filterId,
FwpsApplyModifiedLayerData0 void contract, FwpsRedirectHandleCreate0 3-arg
form, separate CREATE/CLOSE/CLEANUP dispatch, SET_CONFIG input+output
validation with full rollback, paired apply/release on every classify exit,
IoCreateDeviceSecure SDDL (SYSTEM/Administrators), redirect-state loop
guard, unload with checked unregister.

### wfp_driver.cpp / wfp_backend.cpp (audit 03/05/09)
Stage-classified errors (sys file missing / service missing / image mismatch
/ signature blocked / device open / configure), shared-mode device open,
existing-service ImagePath validation, read-only Diagnose() for wfp_probe.
Filter is scoped to TCP at the BFE layer (IP_PROTOCOL condition); every
cleanup return value is checked and reported.

### exp_engine.cpp — restored and completed (audit 03/06/07/08)
* S0..S7 staged startup with structured status events
  (STARTING -> PHONE_OK -> DRIVER_READY -> FILTER_READY -> READY;
  TCP_VERIFIED / DNS_VERIFIED appear only on real first-session evidence).
* [R1] ordering: redirect records attached to the proxy socket BEFORE the
  TCP connect (new ExpSocks5CreateDialSocket + ExpSocks5TcpConnectPrepared;
  the v0.6.0 SOCKS5 protocol code itself is unchanged).
* [R12] contract: redirect record/context queries follow the documented
  insufficient-buffer protocol; query error / plain connection / invalid
  context are separately counted; no silent direct egress.
* Session lifecycle: workers own shared session+env; Stop() cancels and
  JOINS everything; recv hard errors tear down both legs.
* Per-outcome accounting: ok / cancel / upstream-target / proxy-link /
  WFP-contract / admission-reject.
* DNS return path: engine-internal loopback UDP forwarder (127.0.0.1:15353,
  phone SOCKS5 UDP ASSOCIATE -> resolver pool) with dns_shared validation,
  TC/NXDOMAIN semantics and clamped budgets. Transparent system-wide DNS
  interception is NOT claimed; system DNS settings are never modified.
* Health watchdog: 30 s phone probe, one PHONE_LOST_AUTO_DISCONNECT after
  two consecutive failures (existing UI hook).

### app_main.cpp (audit 03/08)
First-line build identity in `linkhelm-wfp.log`, dedicated mutex namespace
(`LinkHelmWfpSingletonBeta0_1_0`) with explicit cross-edition conflict
diagnostics, permanent errors (`PERMANENT:` prefix) skip the 10-retry loop,
UDP probe button re-labelled as a NATIVE UDP DNS test.

### Preserved unchanged (audit table 8)
exp_socks5 protocol code (682 lines + split-dial interface), dns_shared
(222 lines, TC/ANCOUNT completion), net_control / file_transfer / tray,
Android phone app. Restored from v0.6.0: liveness_probe and
fast_handshake_probe tests.

## Status vs audit gates

* Gate A (WDK build/sign/install): source repaired; building LinkHelmWfp.sys
  still requires VS+WDK on a driver machine — see driver/linkhelmwfp/README.md.
* Gate B/C (phone link, TCP): code paths implemented; needs the signed .sys
  and an authorized test target for end-to-end evidence.
* Gate D (DNS): loopback forwarder implemented and verifiable with
  `nslookup example.com 127.0.0.1:<port>`; transparent DNS is out of scope.
* Gate E (UDP): not implemented; explicitly UNVERIFIED.
* Gate F (lifecycle): Stop is joining and idempotent; 30x start/stop soak
  still to be run on a driver-capable machine.
