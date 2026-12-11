# Security, risk notice and acceptable use

LinkHelm-WFP is an **experimental** connection-level proxying and packet-lab project for your own devices.
It builds and loads a **kernel-mode driver**; treat it as early-stage research code, not production software.

## Risk notice (read before use)

* **Run WFP mode only inside a disposable virtual machine, or on a secondary system you can restore.**
  Do not load the driver on a primary work machine or any machine you cannot easily reset.
* The kernel driver is **test-signed**. It is intended only for isolated lab machines whose operator
  has explicitly trusted the test certificate (`wfp/test021.cer`). It is **not** suitable for
  production deployment; a shipping release would need a proper signing identity.
* A kernel driver runs with the highest privilege in the operating system. Bugs in early-stage kernel
  code can destabilize the whole machine. Save your work and keep a recovery path (snapshot / restore
  media) before you install or run the driver.
* The driver is installed and loaded **by you, manually**, on the machine where it runs. Kernel drivers
  are **per-machine**: installing in one VM never installs it on the host or on another machine.
  The application never installs services or changes signing policy on its own.
* `Web (no driver)` mode loads no kernel driver and does not change system proxy settings; use it when
  you only need to verify proxy connectivity on a normal machine.
* WFP objects are created in a **dynamic session**: closing the app removes only this product's own
  objects. No virtual adapter, route change, system DNS/proxy change, or edits to other products' rules.
* This is an IPv4 private-link lab. It is not a completed full-system tunnel and is not intended for
  Daily Driver use. Ordinary UDP/QUIC are unverified in this milestone.

## Acceptable use

* Only use it on machines and networks you are authorized to administer, and only redirect traffic of
  authorized test applications.
* Do not use this project to bypass corporate, school, or third-party security policy.
* Credentials stay local in the existing configuration. No telemetry, upload, or data collection is added.
* Keep the test signing certificate and any logs private. Report security issues privately to the
  repository owner; do not publish credentials, signing keys or customer logs in issues.

## Supported scope

Windows 10/11 x64. The WFP mode requires administrator rights and BFE; the driver is test-signed and
requires an isolated, trusted test machine. The `Web (no driver)` mode needs neither.

## Reporting

Please report security issues privately to the repository owner. Do not include secrets, signing keys,
or personal logs in public issues.
