// LinkHelm-WFP — WFP connection-redirect + SOCKS5 relay data plane.
//
// Architecture (see docs/WFP_MIGRATION.md):
//   authorized app -> Windows TCP/IP -> WFP ALE_CONNECT_REDIRECT_V4 callout
//   -> loopback relay listener (this engine) -> existing SOCKS5 client
//   -> Android Host -> Internet.
//
// What is deliberately NOT in this layer: WinDivert capture/injection,
// SYN/FIN/RST reflection, NAT tables, UDP datagram injection.
//
// beta0.1.0 capability reporting contract (audit 08): the UI shows
// structured stages (STARTING -> PHONE_OK -> DRIVER_READY -> FILTER_READY ->
// READY, then TCP_VERIFIED / DNS_VERIFIED on first real evidence) and never
// claims a fully verified transparent proxy.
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
    // Loopback UDP port of the engine-internal DNS forwarder service
    // (queries are relayed through the phone's SOCKS5 UDP ASSOCIATE).
    // This is an explicit service, NOT transparent system-wide DNS
    // interception; 0 disables it.
    int dns_port = 15353;
};

class ExpEngine {
public:
    using LogFn = std::function<void(const std::wstring&)>;
    using StateFn = std::function<void(const std::wstring&)>;
    // Structured stage notification (audit 08). Values seen by the UI:
    //   "STARTING", "PHONE_OK", "DRIVER_READY", "FILTER_READY", "READY ...",
    //   "TCP_VERIFIED ...", "DNS_VERIFIED ...", "PHONE_LOST_AUTO_DISCONNECT"
    using StageFn = std::function<void(const std::wstring&)>;

    ExpEngine(LogFn log, StateFn status);
    ExpEngine(LogFn log, StateFn status, StageFn stage);
    ~ExpEngine();

    // Blocking until the data plane is up (or failed). Safe to call once;
    // further Start calls without Stop return false.
    bool Start(const ExpConfig& cfg, std::wstring* error);
    // Stops WFP rules, driver, listener and sessions in dependency order.
    void Stop();

    // Capability reporting (audit 08: never show unverified as connected).
    uint16_t dns_port_bound() const;   // 0 when the forwarder is off
    bool tcp_verified() const;         // first redirected session succeeded
    bool dns_verified() const;         // first forwarded reply delivered

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace linkhelm
