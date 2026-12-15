# WFP migration design (beta0.2.4, ABI1.1 line)

## Decision

The migration review (`LinkHelm_WFP_v0.5.12_migration_review.docx`) concluded
that simplewall is a user-mode firewall rule manager, **not** a redirect
driver, and that its GPLv3 license makes direct porting undesirable. This
branch therefore:

1. keeps the frozen v0.6.0 application and phone protocol;
2. implements an independent WFP connect-redirect callout from Microsoft's
   public API contract; and
3. removes WinDivert only when the replacement path is in place.

## Layering

| Layer | Responsibility |
|---|---|
| `driver/linkhelmwfp` | Register ALE_CONNECT_REDIRECT_V4 callout; skip loopback/private/already-redirected connections; write original endpoint into the redirect context; redirect to loopback relay; no DNS/SOCKS5 parsing |
| `src/wfp_backend.cpp` | Dynamic BFE session, own provider/sublayer/callout/filter, transaction begin/commit/abort, reverse-order removal |
| `src/wfp_driver.cpp` | Demand-start service, device I/O, relay PID/port configuration |
| `src/exp_engine.cpp` | Accept redirected connections, validate redirect context, dial phone SOCKS5, set redirect records on proxy socket, pump bytes, manage budget/lifecycle |
| `src/exp_socks5.cpp` | Unchanged RFC 1928/1929 client |
| `android/` | Unchanged SOCKS5 host protocol; product-level naming/version only |

## Contract details

* Redirect context ABI: 24 bytes, magic `0x4C485746`, network-order IPv4+port,
  flow id. Shared header: `shared/linkhelm_wfp.h`.
* User mode must query both redirect records and redirect context on the
  accepted socket, and set the records on the new SOCKS5 socket. Missing
  context => refuse and reset; never fall back to direct egress.
* WFP objects live in a **dynamic session**; all are removed on Stop and
  automatically on crash. Cleanup only touches our own GUIDs.
* Filter has no conditions and moderate weight; fine policy is in the callout.
  We do not copy simplewall's global block rules, weights or firewall toggles.

## Lifecycle

Start: validate config -> SOCKS5 precheck -> G0 egress check -> read-only route
snapshot -> loopback listener -> driver service + callout registration -> WFP
objects in one transaction -> worker threads -> "TCP taken over" status.

Stop: withdraw WFP objects -> stop driver -> close listener -> join threads ->
close live sessions -> verify budget drained -> report counters.

## Explicitly out of scope in this milestone

* DNS: no UDP:53 interception and no transparent DNS relay. UI says UNVERIFIED.
* Ordinary UDP/QUIC: no WFP datagram redirect and no SOCKS5 UDP association
  driving in this backend. UI says UNVERIFIED.
* No route/DNS/proxy/system firewall changes, no anti-cheat exceptions.
