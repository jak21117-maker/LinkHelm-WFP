# LinkHelm-WFP

Private fork of **LinkHelm-exp v0.6.0** (full baseline). The WinDivert packet-
capture data plane has been removed and replaced with a **Windows Filtering
Platform (WFP) connection-redirect** backend. The phone (Android) SOCKS5 host
is kept.

> **Honest capability statement (beta0.1.0):** TCP connections from eligible
> applications are redirected at the WFP connect layer and relayed through the
> phone SOCKS5 service; the UI reports TCP_VERIFIED only after the first
> redirected session succeeds. DNS runs as an explicit **loopback forwarder
> service** (engine-internal, 127.0.0.1, port in the log) relayed via the
> phone's SOCKS5 UDP ASSOCIATE — system DNS settings are never modified.
> Ordinary UDP/QUIC are **NOT verified** in this milestone.

## Data path

```
authorized app
  -> Windows TCP/IP stack
  -> WFP ALE_CONNECT_REDIRECT_V4 callout (kernel)
  -> loopback relay on 127.0.0.1:18108 (user mode)
  -> existing SOCKS5 client (RFC 1928/1929)
  -> Android Host -> Internet

DNS (explicit service, not transparent):
  local app -> 127.0.0.1:15353 UDP -> SOCKS5 UDP ASSOCIATE
            -> public resolver -> validated reply -> caller
```

## Repository layout

```
src/          6 original user-mode C++ units + WFP backend/controller + DNS helpers
driver/       independent WDK connect-redirect callout driver (source + INF + vcxproj)
shared/       GUIDs, IOCTL codes, redirect-context ABI shared by kernel and user mode
android/      v0.6.0 phone app, product-level adaptation only (no protocol rewrite)
tests/        protocol / policy / read-only driver diagnostics
docs/         migration design, verification evidence, dependency notices
CMakeLists.txt
```

## Building Windows (user mode)

MinGW-w64 or MSVC, C++17. With the bundled toolchain:

```bat
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_CXX_COMPILER=<mingw64>/bin/g++.exe
cmake --build build --parallel
```

Produces `LinkHelmWFP.exe`, `exp_selftest.exe`, `relay_policy_test.exe`,
`socks5_probe.exe` and `wfp_probe.exe`. The user-mode build needs no WinDivert
DLL/SYS and no WDK headers.

## Building the kernel callout

See `driver/linkhelmwfp/README.md`. Requires Visual Studio + WDK matching the
installed Windows SDK, and a properly signed `linkhelmwfp.sys` placed next to
`LinkHelmWFP.exe`. Test signing is for a dedicated VM only; HVCI requires WHQL.

## Runtime requirements and constraints

* Windows 10/11 x64, administrator rights for the kernel driver / BFE session.
* WFP objects are created in a **dynamic session**: closing the app (or a
  crash) removes only LinkHelm-WFP's own objects.
* No virtual adapter, no route modifications, no system DNS/proxy changes, no
  changes to other products' firewall rules.
* DNS: use the loopback forwarder port (see the log) with any DNS client, or
  keep native DNS if the current network provides working resolution.
  Transparent system-wide DNS interception is not implemented.
* UDP (non-DNS) and QUIC: not carried over to WFP yet.

## Verification

Run `exp_selftest.exe` and `relay_policy_test.exe` (no admin, no network).
`wfp_probe.exe` is read-only and reports whether the callout driver is running.
See `docs/TEST_EVIDENCE.md` for the recorded results and the remaining gates.

## License

MIT (same as LinkHelm-exp). `simplewall` (GPLv3) was used only as a read-only
architectural reference; none of its source is vendored or linked. See
`THIRD_PARTY_NOTICES.md`.
