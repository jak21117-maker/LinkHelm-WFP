# Third-party notices

## Included / derived

| Component | License | Use |
|---|---|---|
| LinkHelm-exp v0.6.0 baseline | MIT | Frozen source baseline; SOCKS5 client, DNS wire helpers, GUI |
| Microsoft WFP public API (fwpmu/fwpsk) | Microsoft SDK license | Header/API usage only; no Microsoft source vendored |

## Explicitly NOT included

| Component | License | Status |
|---|---|---|
| WinDivert | LGPL-2.1 / GPL-2.0 dual | DLL, SYS and header removed from this repository and from release artifacts |
| simplewall | GPLv3 | Read-only architectural reference only; no source, binaries or generated code copied |
| wfp-divert (okatodev) | MIT | Historical design reference in the frozen baseline; vendored copy removed |

The private repository status does not remove any upstream license obligation.
If any GPL code is introduced later, review distribution terms before release.

## Development signing note

`ci/debug.keystore` is inherited from the baseline and is **development only**.
It must never be used as a production signing identity.
