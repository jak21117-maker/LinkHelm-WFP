// LinkHelm-WFP — no-driver Web mode (explicit HTTP proxy through the phone).
//
// This mode NEVER touches the kernel driver, WFP, routes, or DNS. It only:
//   1) probes the phone's HTTP proxy (default port 8081) for reachability,
//   2) backs up the current per-user WinINET proxy,
//   3) points the system proxy at the phone so ordinary browsers work,
//   4) verifies HTTPS through that proxy, and
//   5) restores the exact original proxy on stop / exit / failure.
//
// It is intentionally separate from ExpEngine: Web mode and WFP mode are
// mutually exclusive, because both want to own the system's traffic path.
#pragma once

#include <functional>
#include <string>

namespace linkhelm {

struct WebProxyResult {
    bool ok = false;
    // Machine-readable reason, one of:
    //   ok | bad_ip | unreachable | proxy_refused | proxy_no_response |
    //   https_failed | backup_failed | set_failed | registry_denied
    std::wstring reason;
    std::wstring detail;  // human-readable, safe to show in the UI/log
};

class WebProxy {
public:
    using LogFn = std::function<void(const std::wstring&)>;

    explicit WebProxy(LogFn log = nullptr);
    ~WebProxy();

    WebProxy(const WebProxy&) = delete;
    WebProxy& operator=(const WebProxy&) = delete;

    // True when this session currently owns the system proxy.
    bool active() const;

    // Probe the phone HTTP proxy without changing anything (TCP + HTTP CONNECT).
    // phone_ip comes from the UI field — never hard-coded to 192.168.49.1.
    static WebProxyResult Probe(const std::wstring& phone_ip, int port,
                                LogFn log = nullptr);

    // Enable: probe -> backup -> set system proxy -> verify HTTPS through proxy.
    // On any failure the original proxy is restored before returning.
    WebProxyResult Enable(const std::wstring& phone_ip, int port);

    // Restore the exact original proxy settings. Idempotent.
    WebProxyResult Disable();

    // If a previous process crashed while Web mode was active, the backup file
    // remains. Call this at startup to restore it once, then it is consumed.
    static WebProxyResult RestoreFromCrash(LogFn log = nullptr);

    // The HTTP proxy port on the phone (HostService.HTTP_PROXY_PORT).
    static const int kDefaultHttpPort = 8081;

private:
    struct Impl;
    Impl* impl_;
};

}  // namespace linkhelm
