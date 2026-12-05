// LinkHelm-WFP — WFP connection-redirect + SOCKS5 relay data plane.
//
// Architecture (see docs/WFP_MIGRATION.md):
//   authorized app -> Windows TCP/IP -> WFP ALE_CONNECT_REDIRECT_V4 callout
//   -> loopback relay listener (this engine) -> existing SOCKS5 client
//   -> Android Host -> Internet.
//
// What is deliberately NOT in this layer: WinDivert capture/injection,
// SYN/FIN/RST reflection, NAT tables, DNS cache, UDP datagram injection.
// DNS and ordinary UDP remain explicitly UNVERIFIED in the first WFP build;
// the UI must show that status instead of claiming a full transparent proxy.
//
// Public Start/Stop contract is unchanged from LinkHelm-exp v0.6.0 so the
// existing GUI wiring stays valid.
#pragma once

#include "dns_shared.h"

#include <atomic>
#include <functional>
#include <memory>
#include <string>

namespace linkhelm {

struct ExpConfig {
    std::wstring phone_ip;       // e.g. 192.168.49.1 (Wi-Fi Direct GO)
    int phone_port = 8080;       // SOCKS5 on the phone
    std::wstring socks_user;     // RFC 1929
    std::wstring socks_pass;
    // Loopback TCP port that receives WFP-redirected connects. 0 = ephemeral.
    int relay_port = 18108;
};

class ExpEngine {
public:
    using LogFn = std::function<void(const std::wstring&)>;
    using StateFn = std::function<void(const std::wstring&)>;

    ExpEngine(LogFn log, StateFn status);
    ~ExpEngine();

    // Blocking until the data plane is up (or failed). Safe to call once;
    // further Start calls without Stop return false.
    bool Start(const ExpConfig& cfg, std::wstring* error);
    // Stops WFP rules, driver, listener and sessions in dependency order.
    void Stop();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace linkhelm
