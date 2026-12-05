# LinkHelmWfp — WFP connect-redirect callout driver

Windows 10/11 x64 WDK driver. This is an **independent implementation** based
on Microsoft's public WFP documentation ("Using Bind or Connect Redirection",
WFPSampler `ClassifyFunctions_ProxyCallouts.cpp`). No simplewall source is
compiled into this driver.

## What it does

* Registers a callout at `FWPS_LAYER_ALE_CONNECT_REDIRECT_V4`.
* Redirects **eligible IPv4 TCP connect requests** to a loopback relay port
  owned by the LinkHelm-WFP user-mode process.
* Places the original destination (IP + port) in the WFP redirect context so
  the relay can recover it with `SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT`.
  The relay must set the redirect records on the SOCKS5 socket with
  `SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS`.
* Skips loopback / private / link-local destinations and anything already
  redirected by another WFP client. It never modifies DNS, routes, the system
  proxy or another product's firewall rules.
* Does **not** parse packets, create SOCKS5 sessions or read application data.

## Building

1. Install Visual Studio 2022 + Windows SDK + WDK matching the installed SDK.
2. Open `linkhelmwfp.vcxproj` (Target: `Windows10 x64 Release` / `Windows11 x64 Release`).
3. Copy `linkhelmwfp.sys` next to `LinkHelmWFP.exe`.
4. Sign with a proper code-signing certificate for deployment. Test signing is
   for a dedicated test VM only. HVCI requires a WHQL-signed kernel driver.

## Status

Source is provided for controlled development on a dedicated test machine.
This workspace does not include a WDK toolchain, so no signed `.sys` binary is
shipped here. The user-mode relay compiles and runs without the driver, but
TCP takeover only engages once this signed driver is installed and started.
