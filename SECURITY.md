# Security and acceptable use

LinkHelm-WFP is a connection-level proxying experiment for your own devices.

* Only use it on machines and networks you are authorized to administer.
* Only redirect traffic of authorized test applications. Do not use this
  project to bypass corporate, school or third-party security policy.
* The kernel driver must be built and signed through normal channels. The
  user-mode app refuses to claim TCP takeover unless driver configuration and
  WFP object installation both succeed.
* Credentials are kept locally in the existing configuration; no telemetry,
  upload or data collection is added.
* Report security issues privately to the repository owner. Do not publish
  credentials, signing keys or customer logs in issues.
