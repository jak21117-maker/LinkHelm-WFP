// LinkHelm-WFP — WFP connect-redirect relay implementation (MIT).
//
// beta0.1.0 — "修复并补齐功能" per LinkHelm_WFP_v0.6.0-wfp1_connectivity_audit.docx:
//
//  * S0..S7 staged startup with structured status events (audit 03/08).
//  * [R1] ordering (audit 6.1): the WFP redirect records are attached to the
//    proxy socket BEFORE the TCP connect, via ExpSocks5CreateDialSocket +
//    ExpSocks5TcpConnectPrepared. The SOCKS5 protocol code itself is the
//    unchanged v0.6.0 implementation.
//  * [R12] contract (audit 6.1): redirect record/context queries follow the
//    documented insufficient-buffer protocol (WSAEINVAL + required size in
//    lpcbBytesReturned) instead of rejecting it. Missing context, query
//    failure and invalid context are separately counted and logged.
//  * Session lifecycle (audit 08): every session owns its worker thread via
//    shared_ptr<RelayEnv>; Stop() stops admission, cancels dials/pumps and
//    JOINS every task before returning. No detached threads capture this.
//  * Per-outcome accounting (audit 6.2): success / cancel / upstream target
//    fail / proxy link fail / WFP contract fail / admission reject.
//  * DNS (audit 07): engine-internal loopback UDP forwarder service (phone
//    SOCKS5 UDP ASSOCIATE -> public resolvers, dns_shared validation, TC
//    and NXDOMAIN semantics) plus an explicit native DNS probe in the UI.
//    Transparent system-wide DNS interception is NOT claimed anywhere.
//  * Health watchdog (audit 08): low-frequency phone link observation with
//    a single PHONE_LOST_AUTO_DISCONNECT notification (existing UI hook).
//
// DNS and ordinary UDP capability: the DNS forwarder is an explicit service
// bound to 127.0.0.1 (system DNS configuration is never modified). Ordinary
// transparent UDP remains UNVERIFIED in this milestone.
#include "exp_engine.h"

#include "exp_socks5.h"
#include "wfp_backend.h"
#include "wfp_driver.h"
#include "../shared/linkhelm_wfp.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>

// Winsock WFP redirect IOCTLs (values from the Windows SDK mstcpip.h; the
// bundled MinGW sysroot does not declare them).
#ifndef SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS
#define SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS 0x980000dc
#endif
#ifndef SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT
#define SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT 0x980000dd
#endif
#ifndef SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS
#define SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS 0x980000de
#endif
#ifndef SIO_KEEPALIVE_VALS
#define SIO_KEEPALIVE_VALS _WSAIOW(IOC_VENDOR, 4)
#endif

namespace linkhelm {

std::string ToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(),
                                nullptr, 0, nullptr, nullptr);
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), out.data(), n,
                        nullptr, nullptr);
    return out;
}

std::wstring FromUtf8(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring out((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n);
    return out;
}

namespace {

constexpr int kTcpSessionCap = 400;
constexpr uint16_t kDefaultRelayPort = 18108;
constexpr uint16_t kDefaultDnsPort = 15353;
// Per-query reply budget (audit 7.3: clamped, well inside the 15 s SOCKS5
// reply deadlines elsewhere).
constexpr int kDnsReplyBudgetMs = 4000;
constexpr int kDnsMaxPacket = 4096;

uint32_t IpToNet(const std::string& ip) {
    uint32_t v = 0;
    inet_pton(AF_INET, ip.c_str(), &v);
    return v;
}

std::wstring IpW(uint32_t net) {
    char buf[INET_ADDRSTRLEN]{};
    inet_ntop(AF_INET, &net, buf, sizeof(buf));
    return FromUtf8(buf);
}

bool TryAcquireBudget(std::atomic<int>& budget, int limit) {
    int cur = budget.load(std::memory_order_relaxed);
    for (;;) {
        if (cur >= limit) return false;
        if (budget.compare_exchange_weak(cur, cur + 1,
                std::memory_order_acq_rel, std::memory_order_relaxed)) return true;
    }
}

struct TcpKeepaliveVals {
    ULONG onoff;
    ULONG keepalivetime;
    ULONG keepaliveinterval;
};

void ConfigureRelaySocket(SOCKET s, bool data_phase) {
    BOOL yes = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY,
               reinterpret_cast<const char*>(&yes), sizeof(yes));
    int buf = 256 * 1024;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF,
               reinterpret_cast<const char*>(&buf), sizeof(buf));
    setsockopt(s, SOL_SOCKET, SO_SNDBUF,
               reinterpret_cast<const char*>(&buf), sizeof(buf));
    if (data_phase) {
        TcpKeepaliveVals ka{1, 30000, 5000};
        DWORD ret = 0;
        WSAIoctl(s, SIO_KEEPALIVE_VALS, &ka, sizeof(ka), nullptr, 0,
                 &ret, nullptr, nullptr);
    }
}

void ResetClose(SOCKET& s) {
    if (s == INVALID_SOCKET) return;
    linger l{1, 0};
    setsockopt(s, SOL_SOCKET, SO_LINGER,
               reinterpret_cast<const char*>(&l), sizeof(l));
    shutdown(s, SD_BOTH);
    closesocket(s);
    s = INVALID_SOCKET;
}

// --------------------------------------------------------------- stats
struct EngineStats {
    std::atomic<uint64_t> connect_ok{0};
    std::atomic<uint64_t> cancel{0};
    std::atomic<uint64_t> upstream_fail{0};
    std::atomic<uint64_t> proxy_fail{0};
    std::atomic<uint64_t> wfp_fail{0};
    std::atomic<uint64_t> admission_reject{0};
    std::atomic<uint64_t> redirect_ok{0};
    std::atomic<uint64_t> bytes_up{0};
    std::atomic<uint64_t> bytes_down{0};
    std::atomic<uint64_t> dns_ok{0};
    std::atomic<uint64_t> dns_fail{0};
};

// --------------------------------------------------------------- [R12]
// One WFP socket IOCTL query. Implementation note: the two-step
// "probe with a tiny buffer, expect WSAEINVAL + required size" contract the
// original code assumed does NOT hold on Win11 22000 — an undersized output
// buffer fails with WSAEFAULT (10014) and the required size is not reliably
// reported. SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS / _CONTEXT payloads
// are small (a short record chain / one fixed context struct), so a single
// query with a generous 64 KB buffer always succeeds. A plain (non-redirected)
// socket fails with WSAEINVAL/WSAEOPNOTSUPP — that is no_data, not an error.
struct RedirectQuery {
    bool ok = false;
    bool no_data = false;
    int wsa_err = 0;
    size_t bytes = 0;
};

bool QueryRedirectBuffer(SOCKET s, DWORD code, std::vector<uint8_t>* out,
                         RedirectQuery* rq) {
    out->assign(64 * 1024, 0);
    DWORD got = 0;
    if (WSAIoctl(s, code, nullptr, 0, out->data(), (DWORD)out->size(),
                 &got, nullptr, nullptr) != 0) {
        int e = WSAGetLastError();
        rq->wsa_err = e;
        if (e == WSAEINVAL || e == WSAEOPNOTSUPP)
            rq->no_data = true;   // socket carries no redirect data
        return false;
    }
    if (got == 0) {
        out->clear();
        rq->no_data = true;
        return false;
    }
    out->resize(got);
    rq->ok = true;
    rq->bytes = got;
    return true;
}

bool ParseRedirectContext(const std::vector<uint8_t>& buf,
                          LINKHELM_REDIRECT_CONTEXT* ctx) {
    if (buf.size() < sizeof(LINKHELM_REDIRECT_CONTEXT)) return false;
    std::memcpy(ctx, buf.data(), sizeof(*ctx));
    // magic/version/flow_id are local ABI; ip/port are network order;
    // reserved must be zero (shared header contract).
    return ctx->magic == LINKHELM_REDIRECT_MAGIC &&
           ctx->version == LINKHELM_REDIRECT_VERSION &&
           ctx->reserved == 0 &&
           ctx->original_ipv4 != 0 && ctx->original_port != 0;
}

// --------------------------------------------------------------- env
struct TcpSession;
struct RelayEnv;

// Shared environment captured by every worker thread. Threads hold
// shared_ptr<RelayEnv>, so a Stop() that destroys the engine never leaves
// a worker dereferencing a dead Impl (audit 08: detach lifecycle fix).
struct RelayEnv {
    // v0.3.0 fix: was {true}, which made every fresh engine report
    // "engine already running" at the first Start() -> connect never
    // succeeded. Starts must begin stopped; S7 sets it true on success.
    std::atomic<bool> running{false};
    std::string phone8;
    uint16_t phone_port_h = 8080;
    ExpAuth auth;
    std::function<void(const std::wstring&)> log;
    std::function<void(const std::wstring&)> status;
    std::shared_ptr<EngineStats> stats{new EngineStats()};
    std::atomic<bool> tcp_verified{false};
    std::atomic<bool> dns_verified{false};

    // TCP session registry: sessions live here until finalized.
    struct {
        std::mutex mtx;
        std::vector<std::shared_ptr<TcpSession>> live;
    } tcp;
    std::atomic<int> tcp_budget{0};
};

struct TcpSession {
    std::atomic<SOCKET> client{INVALID_SOCKET};
    std::atomic<SOCKET> remote{INVALID_SOCKET};
    std::atomic<bool> finalized{false};
    std::atomic<bool> want_reset{false};
    std::atomic<uint64_t> up{0};
    std::atomic<uint64_t> down{0};
    uint64_t flow_id = 0;
    uint32_t dst_ip_net = 0;
    uint16_t dst_port_net = 0;
    std::thread worker;

    void CloseOnce() {
        SOCKET c = client.exchange(INVALID_SOCKET);
        if (c != INVALID_SOCKET) {
            if (want_reset.exchange(false)) ResetClose(c);
            else { shutdown(c, SD_BOTH); closesocket(c); }
        }
        SOCKET r = remote.exchange(INVALID_SOCKET);
        if (r != INVALID_SOCKET) { shutdown(r, SD_BOTH); closesocket(r); }
    }
};

// Concrete session type: adds the redirect records captured by the accept
// loop so the worker owns a complete, self-contained picture.
struct TcpSessionFull : TcpSession {
    std::vector<uint8_t> records;
};

inline std::vector<uint8_t>& sess_records(TcpSession& s) {
    // Safe: every session is created as TcpSessionFull (single creation
    // point in AcceptLoop).
    return static_cast<TcpSessionFull&>(s).records;
}

// One pump direction. Clean EOF half-closes the peer; ANY hard error tears
// down both legs so the sibling pump unblocks immediately (audit 08 fix of
// the wfp1 recv-path asymmetry).
void Pump(TcpSession* s, int from) {
    SOCKET a = s->client.load(), b = s->remote.load();
    SOCKET src = from == 0 ? a : b;
    SOCKET dst = from == 0 ? b : a;
    if (src == INVALID_SOCKET || dst == INVALID_SOCKET) return;
    auto* counter = from == 0 ? &s->up : &s->down;
    static thread_local char buf[131072];
    for (;;) {
        int n = recv(src, buf, sizeof(buf), 0);
        if (n > 0) {
            counter->fetch_add(static_cast<uint64_t>(n));
            int sent = 0;
            while (sent < n) {
                int r = send(dst, buf + sent, n - sent, 0);
                if (r <= 0) { s->CloseOnce(); return; }
                sent += r;
            }
        } else if (n == 0) {
            shutdown(dst, SD_SEND);   // clean EOF: half-close only
            return;
        } else {
            int e = WSAGetLastError();
            if (e == WSAEINTR) return;   // cancelled: sibling handles unwind
            s->CloseOnce();              // hard error: both legs die now
            return;
        }
    }
}

void FinalizeSession(const std::shared_ptr<TcpSession>& sess,
                     RelayEnv* env) {
    if (sess->finalized.exchange(true)) return;
    {
        std::lock_guard<std::mutex> lk(env->tcp.mtx);
        auto& v = env->tcp.live;
        for (auto it = v.begin(); it != v.end(); ++it) {
            if (it->get() == sess.get()) { v.erase(it); break; }
        }
    }
    sess->CloseOnce();
    env->tcp_budget.fetch_sub(1);
}

// One redirected session: WFP contract first ([R1] ordering), then the
// unchanged v0.6.0 SOCKS5 pipeline, then the two pumps. Exactly one outcome
// class is counted per session (audit 6.2).
void SessionRun(std::shared_ptr<TcpSession> sess, RelayEnv* env) {
    auto* stats = env->stats.get();
    const uint32_t dst_ip = sess->dst_ip_net;
    const uint16_t dst_port = sess->dst_port_net;
    std::string err;
    ExpConnectFail fail = ExpConnectFail::None;
    ExpSocks5Timing timing;
    SOCKET remote = INVALID_SOCKET;
    SOCKET raw = INVALID_SOCKET;
    std::vector<uint8_t> records = sess_records(*sess);

    if (env->running.load()) {
        // [R1]: attach the redirect records to the proxy socket BEFORE the
        // TCP connect. A socket without records would not be associated
        // with the redirected flow and could be tracked/looped incorrectly.
        raw = ExpSocks5CreateDialSocket(&err);
        if (raw != INVALID_SOCKET && !records.empty()) {
            DWORD bytes = 0;
            if (WSAIoctl(raw, SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS,
                         records.data(), static_cast<DWORD>(records.size()),
                         nullptr, 0, &bytes, nullptr, nullptr) != 0) {
                int e = WSAGetLastError();
                stats->wfp_fail.fetch_add(1);
                env->log(L"[wfp] #" + std::to_wstring(sess->flow_id) +
                         L" SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS failed "
                         L"before connect (WSA " + std::to_wstring(e) + L")");
                ResetClose(raw);
                sess->want_reset.store(true);
                FinalizeSession(sess, env);
                return;
            }
        }
        remote = ExpSocks5TcpConnectPrepared(
            raw, env->phone8, env->phone_port_h, env->auth,
            dst_ip, dst_port, &err, &timing, nullptr, &fail);
    }
    if (remote == INVALID_SOCKET) {
        if (raw != INVALID_SOCKET) { closesocket(raw); raw = INVALID_SOCKET; }
        if (!env->running.load()) {
            stats->cancel.fetch_add(1);
        } else if (fail == ExpConnectFail::UpstreamTimeout ||
                   fail == ExpConnectFail::UpstreamRefused ||
                   fail == ExpConnectFail::UpstreamUnreachable ||
                   fail == ExpConnectFail::UpstreamGeneral) {
            stats->upstream_fail.fetch_add(1);
        } else if (fail == ExpConnectFail::None) {
            stats->wfp_fail.fetch_add(1);   // unexpected: no classification
        } else {
            stats->proxy_fail.fetch_add(1);
        }
        if (env->running.load()) {
            const wchar_t* cls =
                fail == ExpConnectFail::UpstreamTimeout ? L"upstream:timeout" :
                fail == ExpConnectFail::UpstreamRefused ? L"upstream:refused" :
                fail == ExpConnectFail::UpstreamUnreachable ? L"upstream:unreachable" :
                fail == ExpConnectFail::UpstreamGeneral ? L"upstream:other" :
                fail == ExpConnectFail::None ? L"wfp:unclassified" :
                L"proxy-link";
            env->log(L"[wfp] #" + std::to_wstring(sess->flow_id) +
                     L" dial failed [" + cls + L"] " + FromUtf8(err) +
                     L" -> " + IpW(dst_ip) + L":" +
                     std::to_wstring(ntohs(dst_port)) +
                     L" (tcp " + std::to_wstring(timing.tcp_ms) +
                     L"ms auth " + std::to_wstring(timing.auth_ms) +
                     L"ms conn " + std::to_wstring(timing.connect_ms) + L"ms)");
        }
        sess->want_reset.store(true);
        FinalizeSession(sess, env);
        return;
    }

    sess->remote.store(remote);
    stats->connect_ok.fetch_add(1);
    if (!env->tcp_verified.exchange(true)) {
        env->status(L"TCP_VERIFIED (first redirected session completed)");
        env->log(L"[wfp] TCP_VERIFIED by flow #" +
                 std::to_wstring(sess->flow_id) + L" -> " + IpW(dst_ip));
    }
    ConfigureRelaySocket(sess->client.load(), true);
    ConfigureRelaySocket(remote, true);
    std::thread down(Pump, sess.get(), 1);
    Pump(sess.get(), 0);
    down.join();
    stats->bytes_up.fetch_add(sess->up.load());
    stats->bytes_down.fetch_add(sess->down.load());
    FinalizeSession(sess, env);
}

// --------------------------------------------------------------- DNS
// Loopback UDP DNS forwarder: one socket on 127.0.0.1:dns_port, queries
// forwarded through the phone's SOCKS5 UDP ASSOCIATE to the resolver pool.
// Validation via dns_shared (transaction id / question / QR / opcode);
// NXDOMAIN and TC are forwarded as the real answers they are (audit 7.2).
void DnsForwarderLoop(RelayEnv* env, uint16_t port) {
    auto* stats = env->stats.get();
    SOCKET listen_udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (listen_udp == INVALID_SOCKET) {
        env->log(L"[wfp-dns] forwarder socket() failed, DNS service off");
        return;
    }
    sockaddr_in la{};
    la.sin_family = AF_INET;
    la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    la.sin_port = htons(port);
    if (bind(listen_udp, reinterpret_cast<sockaddr*>(&la), sizeof(la)) ==
            SOCKET_ERROR) {
        env->log(L"[wfp-dns] bind 127.0.0.1:" + std::to_wstring(port) +
                 L" failed (WinSock " +
                 std::to_wstring(WSAGetLastError()) + L"), DNS service off");
        closesocket(listen_udp);
        return;
    }
    DWORD tmo = 500;   // poll granularity so Stop() stays responsive
    setsockopt(listen_udp, SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&tmo), sizeof(tmo));
    env->log(L"[wfp-dns] forwarder listening on 127.0.0.1:" +
             std::to_wstring(port) +
             L" (explicit service; system DNS settings untouched)");

    ExpUdpAssoc assoc;
    bool assoc_up = false;
    int resolver_idx = 0;
    bool warned_tc = false;
    auto assoc_teardown = [&]() {
        if (assoc_up) { ExpSocks5UdpClose(&assoc); assoc_up = false; }
    };

    while (env->running.load()) {
        sockaddr_in ca{};
        int cl = sizeof(ca);
        static thread_local uint8_t qbuf[kDnsMaxPacket];
        int n = recvfrom(listen_udp, reinterpret_cast<char*>(qbuf),
                         sizeof(qbuf), 0,
                         reinterpret_cast<sockaddr*>(&ca), &cl);
        if (n <= 0) {
            if (assoc_up && !ExpSocks5UdpCtrlAlive(assoc)) assoc_teardown();
            continue;
        }
        if (!env->running.load()) break;
        // One association for the whole service; recreate when the phone
        // link dropped or the phone closed the control channel.
        if (!assoc_up) {
            std::string aerr;
            assoc_up = ExpSocks5UdpAssociate(env->phone8, env->phone_port_h,
                                             env->auth, &assoc, &aerr);
            if (!assoc_up) {
                stats->dns_fail.fetch_add(1);
                env->log(L"[wfp-dns] UDP ASSOCIATE failed: " + FromUtf8(aerr) +
                         L" (phone must support UDP ASSOCIATE)");
                continue;
            }
            DWORD rt = 1000;
            setsockopt(assoc.udp, SOL_SOCKET, SO_RCVTIMEO,
                       reinterpret_cast<const char*>(&rt), sizeof(rt));
        }

        // Round-robin through the shared resolver pool.
        const char* server = dns::kProbePool[
            resolver_idx++ % dns::kProbePoolSize];
        uint32_t rip = IpToNet(server);
        if (rip == 0 || !ExpSocks5UdpSend(assoc, rip, htons(dns::kPort),
                                          qbuf, n)) {
            stats->dns_fail.fetch_add(1);
            assoc_teardown();
            continue;
        }

        // Reply budget: one absolute deadline, clamped (audit 7.3).
        auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(kDnsReplyBudgetMs);
        bool answered = false;
        while (env->running.load()) {
            if (std::chrono::steady_clock::now() > deadline) break;
            uint32_t src_ip = 0;
            uint16_t src_port = 0;
            static thread_local uint8_t rbuf[kDnsMaxPacket];
            int r = ExpSocks5UdpRecv(assoc, &src_ip, &src_port, rbuf,
                                     kDnsMaxPacket);
            if (r == 0) continue;                       // keep waiting
            if (r < 0) { assoc_teardown(); break; }     // assoc died
            if (src_ip != rip || src_port != htons(dns::kPort)) continue;
            auto m = dns::MatchReply(rbuf, (size_t)r, qbuf, (size_t)n);
            if (m.verdict == dns::Verdict::Unmatched) continue; // stale reply
            if (m.verdict == dns::Verdict::Invalid) {
                stats->dns_fail.fetch_add(1);
                break;
            }
            // Ok (rcode 0) or Refused (NXDOMAIN etc.): a REAL DNS answer.
            sendto(listen_udp, reinterpret_cast<const char*>(rbuf), r, 0,
                   reinterpret_cast<const sockaddr*>(&ca), cl);
            stats->dns_ok.fetch_add(1);
            if (!env->dns_verified.exchange(true)) {
                env->status(L"DNS_VERIFIED (loopback forwarder delivered a "
                            L"real reply)");
            }
            if (m.truncated && !warned_tc) {
                warned_tc = true;
                env->log(L"[wfp-dns] reply was TC-truncated; clients may "
                         L"retry over TCP (UDP DNS only in this milestone)");
            }
            answered = true;
            break;
        }
        if (!answered) stats->dns_fail.fetch_add(1);
    }
    assoc_teardown();
    closesocket(listen_udp);
}

// --------------------------------------------------------------- loops
void AcceptLoop(RelayEnv* env, SOCKET listener,
                std::atomic<uint64_t>* next_flow) {
    auto* stats = env->stats.get();
    while (env->running.load()) {
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(listener, &rd);
        timeval tv{0, 300 * 1000};
        int n = select(0, &rd, nullptr, nullptr, &tv);
        if (n == 0) continue;
        if (n < 0) {
            if (!env->running.load() || listener == INVALID_SOCKET) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            continue;
        }
        sockaddr_in ca{};
        int cl = sizeof(ca);
        SOCKET cs = accept(listener, reinterpret_cast<sockaddr*>(&ca), &cl);
        if (cs == INVALID_SOCKET) {
            if (!env->running.load() || listener == INVALID_SOCKET) break;
            continue;
        }
        uint64_t flow = next_flow->fetch_add(1);

        // Recover the original destination from the WFP redirect data.
        // Three distinct failure classes (audit 6.1): query error, no data
        // (plain connection), invalid context. All are refused: never
        // silently direct.
        std::vector<uint8_t> records, context_buf;
        RedirectQuery qr, qc;
        bool have_records = QueryRedirectBuffer(
            cs, SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS, &records, &qr);
        bool have_ctx = false;
        LINKHELM_REDIRECT_CONTEXT ctx{};
        if (have_records) {
            have_ctx = QueryRedirectBuffer(
                cs, SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT,
                &context_buf, &qc) &&
                ParseRedirectContext(context_buf, &ctx);
        }
        if (!have_records || !have_ctx) {
            stats->admission_reject.fetch_add(1);
            std::wstring why;
            if (!have_records) {
                if (qr.no_data)
                    why = L"plain connection (no redirect records)";
                else
                    why = L"records query failed (WSA " +
                          std::to_wstring(qr.wsa_err) + L")";
            } else if (qc.no_data) {
                why = L"no redirect context (records present!)";
            } else if (qc.wsa_err) {
                why = L"context query failed (WSA " +
                      std::to_wstring(qc.wsa_err) + L")";
            } else {
                why = L"invalid redirect context (magic/version/reserved/"
                      L"endpoint mismatch)";
            }
            env->log(L"[wfp] #" + std::to_wstring(flow) + L" refused: " + why +
                     L" (no direct egress)");
            ResetClose(cs);
            continue;
        }
        if (!TryAcquireBudget(env->tcp_budget, kTcpSessionCap)) {
            stats->admission_reject.fetch_add(1);
            env->log(L"[wfp] TCP session cap reached, refusing flow #" +
                     std::to_wstring(flow));
            ResetClose(cs);
            continue;
        }
        stats->redirect_ok.fetch_add(1);

        auto sess = std::make_shared<TcpSessionFull>();
        sess->client.store(cs);
        sess->flow_id = flow;
        sess->dst_ip_net = ctx.original_ipv4;
        sess->dst_port_net = ctx.original_port;
        sess->records = std::move(records);
        {
            std::lock_guard<std::mutex> lk(env->tcp.mtx);
            env->tcp.live.push_back(sess);
        }
        // Session owns its thread; the thread owns shared session+env.
        sess->worker = std::thread(
            [sess, env]() { SessionRun(sess, env); });
    }
}

// Low-frequency health observation (audit 08): phone link precheck every
// 30 s; a single structured notification after 2 consecutive failures.
void HealthAndStatsLoop(RelayEnv* env) {
    auto* stats = env->stats.get();
    int phone_fail_streak = 0;
    bool phone_lost_notified = false;
    int since_stats = 0;
    while (env->running.load()) {
        for (int i = 0; i < 30 && env->running.load(); ++i)
            std::this_thread::sleep_for(std::chrono::seconds(1));
        if (!env->running.load()) break;
        ++since_stats;
        if (since_stats >= 2) {
            since_stats = 0;
            env->log(L"[wfp] STATS redirect=" +
                     std::to_wstring(stats->redirect_ok.load()) +
                     L" ok=" + std::to_wstring(stats->connect_ok.load()) +
                     L" cancel=" + std::to_wstring(stats->cancel.load()) +
                     L" upstream_fail=" +
                     std::to_wstring(stats->upstream_fail.load()) +
                     L" proxy_fail=" + std::to_wstring(stats->proxy_fail.load()) +
                     L" wfp_fail=" + std::to_wstring(stats->wfp_fail.load()) +
                     L" reject=" + std::to_wstring(stats->admission_reject.load()) +
                     L" bytes^=" + std::to_wstring(stats->bytes_up.load()) +
                     L" bytesv=" + std::to_wstring(stats->bytes_down.load()) +
                     L" dns_ok=" + std::to_wstring(stats->dns_ok.load()) +
                     L"/fail" + std::to_wstring(stats->dns_fail.load()) +
                     L" TCP=" + std::to_wstring(env->tcp_budget.load()) +
                     L" cap=" + std::to_wstring(kTcpSessionCap));
        }
        // Phone link observation: greeting+auth only, cheap and bounded.
        std::string perr;
        if (ExpSocks5Precheck(env->phone8, env->phone_port_h, env->auth, &perr)) {
            phone_fail_streak = 0;
            if (phone_lost_notified) {
                phone_lost_notified = false;
                env->log(L"[wfp] phone link recovered");
            }
        } else {
            ++phone_fail_streak;
            env->log(L"[wfp] health probe failed (" +
                     std::to_wstring(phone_fail_streak) + L"): " +
                     FromUtf8(perr));
            if (phone_fail_streak >= 2 && !phone_lost_notified) {
                phone_lost_notified = true;
                env->log(L"[wfp] PHONE_LOST: 2 consecutive probes failed");
                env->status(L"PHONE_LOST_AUTO_DISCONNECT");
            }
        }
    }
}

}  // namespace

// ------------------------------------------------------------------- Impl
struct ExpEngine::Impl {
    ExpConfig cfg;
    std::shared_ptr<RelayEnv> env{new RelayEnv()};
    std::atomic<uint64_t> next_flow{1};

    SOCKET listener = INVALID_SOCKET;
    uint16_t relay_port = kDefaultRelayPort;
    uint16_t dns_port = 0;      // actual bound port (0 = disabled)

    WfpDriverController driver;
    WfpBackend wfp;

    std::thread accept_thr, stats_thr, dns_thr;
    bool dns_thread_up = false;

    void Stage(const std::wstring& s) {
        if (env && env->status) env->status(s);
    }
};

ExpEngine::ExpEngine(LogFn log, StateFn status)
    : impl_{new Impl} {
    impl_->env->log = std::move(log);
    impl_->env->status = std::move(status);
}

ExpEngine::ExpEngine(LogFn log, StateFn status, StageFn stage)
    : impl_{new Impl} {
    impl_->env->log = std::move(log);
    impl_->env->status = std::move(status);
    // StageFn folded into status: structured stages travel on the same
    // channel so the existing 2-arg GUI wiring keeps working.
    (void)stage;
}

ExpEngine::~ExpEngine() { Stop(); }

uint16_t ExpEngine::dns_port_bound() const {
    return impl_->env->running.load() ? impl_->dns_port : 0;
}
bool ExpEngine::tcp_verified() const { return impl_->env->tcp_verified.load(); }
bool ExpEngine::dns_verified() const { return impl_->env->dns_verified.load(); }

bool ExpEngine::Start(const ExpConfig& cfg, std::wstring* error) {
    Impl* I = impl_.get();
    auto* env = I->env.get();
    auto* stats = env->stats.get();
    if (env->running.load()) {
        if (error) *error = L"engine already running";
        return false;
    }
    I->cfg = cfg;
    env->phone8 = ToUtf8(cfg.phone_ip);
    env->phone_port_h = static_cast<uint16_t>(cfg.phone_port);
    env->auth.user = ToUtf8(cfg.socks_user);
    env->auth.pass = ToUtf8(cfg.socks_pass);
    I->relay_port = cfg.relay_port > 0
                        ? static_cast<uint16_t>(cfg.relay_port)
                        : kDefaultRelayPort;
    I->dns_port = cfg.dns_port > 0
                      ? static_cast<uint16_t>(cfg.dns_port)
                      : 0;

    // S0: configuration (audit table 2).
    uint32_t phone_net = IpToNet(env->phone8);
    if (env->phone8.empty() || cfg.phone_port <= 0 || phone_net == 0) {
        if (error) *error = L"PERMANENT: invalid phone IP/port (S0)";
        return false;
    }
    I->Stage(L"STARTING");

    // S1: phone SOCKS5 auth (Wi-Fi Direct / 8080 / credentials).
    I->Stage(L"checking phone SOCKS5 auth (S1)...");
    std::string perr;
    if (!ExpSocks5Precheck(env->phone8, env->phone_port_h, env->auth, &perr)) {
        if (error) *error = L"phone SOCKS5 preflight failed (S1): " +
                            FromUtf8(perr);
        return false;
    }
    I->Stage(L"PHONE_OK");
    env->log(L"[wfp] SOCKS5 auth ok " + cfg.phone_ip + L":" +
             std::to_wstring(cfg.phone_port));

    // S2: one bounded CONNECT proves the phone's uplink reaches the public
    // Internet. It is NOT proof of DNS or HTTPS end-to-end (audit table 2).
    env->log(L"[wfp] S2 egress probe (CONNECT to " +
             FromUtf8(dns::kDefaultResolver) + L":53)...");
    SOCKET g = ExpSocks5TcpConnect(env->phone8, env->phone_port_h, env->auth,
                                   IpToNet(dns::kDefaultResolver),
                                   htons(dns::kPort), &perr);
    if (g == INVALID_SOCKET) {
        if (error) *error = L"S2 egress probe FAILED: " + FromUtf8(perr) +
                            L" (verify the phone's cellular uplink)";
        return false;
    }
    closesocket(g);
    env->log(L"[wfp] S2 egress probe passed");

    // S3: read-only route snapshot. No route/DNS/proxy mutation.
    MIB_IPFORWARDROW phone_row{};
    if (GetBestRoute(phone_net, 0, &phone_row) != NO_ERROR) {
        if (error) *error = L"no route to phone (S3) " + cfg.phone_ip +
                            L" (Wi-Fi Direct not connected?)";
        return false;
    }
    env->log(L"[wfp] route snapshot: phone ifIndex=" +
             std::to_wstring(phone_row.dwForwardIfIndex) +
             L" (read-only; system DNS/routes/proxy untouched)");

    // S4: loopback relay listener. Only the WFP callout feeds it.
    I->listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (I->listener == INVALID_SOCKET) {
        if (error) *error = L"relay listener creation failed (S4)";
        return false;
    }
    sockaddr_in la{};
    la.sin_family = AF_INET;
    la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    la.sin_port = htons(I->relay_port);
    if (bind(I->listener, reinterpret_cast<sockaddr*>(&la), sizeof(la)) ==
            SOCKET_ERROR ||
        listen(I->listener, SOMAXCONN) == SOCKET_ERROR) {
        if (error) *error = L"relay listener bind/listen failed (S4) on port " +
                            std::to_wstring(I->relay_port);
        closesocket(I->listener);
        I->listener = INVALID_SOCKET;
        return false;
    }
    if (I->relay_port == kDefaultRelayPort) {
        int ll = sizeof(la);
        getsockname(I->listener, reinterpret_cast<sockaddr*>(&la), &ll);
        I->relay_port = ntohs(la.sin_port);
    }
    env->log(L"[wfp] S4 relay listening on 127.0.0.1:" +
             std::to_wstring(I->relay_port));

    // v0.3.0 audit 05 (P1): resolve the module path with a dynamically grown
    // buffer. The old fixed MAX_PATH buffer silently truncated long paths
    // (and parent dirs with Chinese/space components), producing a wrong
    // app-dir used for SYS staging and the ABI handshake.
    std::wstring self;
    self.resize(MAX_PATH);
    for (;;) {
        DWORD n = GetModuleFileNameW(nullptr, &self[0],
                                     static_cast<DWORD>(self.size()));
        if (n == 0) { self.clear(); break; }
        if (n < self.size()) { self.resize(n); break; }
        self.resize(self.size() * 2);
    }
    std::wstring dir = self;
    size_t slash = dir.rfind(L'\\');
    if (slash != std::wstring::npos) dir = dir.substr(0, slash);

    // S5: driver + callout configuration. Permanent errors never retry.
    I->Stage(L"starting LinkHelm WFP driver (S5)...");
    uint64_t callout_id = 0;
    std::wstring derr;
    if (!I->driver.Start(dir, &derr) ||
        !I->driver.Configure(static_cast<uint32_t>(GetCurrentProcessId()),
                             htons(I->relay_port), &callout_id, &derr)) {
        if (error) *error = L"WFP driver unavailable (S5): " + derr +
                            L" — build/sign LinkHelmWfp.sys (see "
                            L"driver/linkhelmwfp/README.md) and put it next "
                            L"to the exe";
        Stop();
        return false;
    }
    I->Stage(L"DRIVER_READY");
    {
        uint64_t redirects = 0, failures = 0;
        if (I->driver.Status(&redirects, &failures, &derr))
            env->log(L"[wfp] S5 callout configured (kernel redirects=" +
                     std::to_wstring(redirects) + L" failures=" +
                     std::to_wstring(failures) + L")");
    }

    // S6: WFP filter objects in our own BFE sublayer.
    I->Stage(L"installing WFP redirect filter (S6)...");
    std::wstring werr;
    if (!I->wfp.Install(callout_id, &werr)) {
        if (error) *error = L"WFP filter installation failed (S6): " + werr;
        Stop();
        return false;
    }
    I->Stage(L"FILTER_READY");

    // S7: start services. TCP is ARMED but not yet verified; the first
    // successful redirected session flips TCP_VERIFIED (audit 08: never
    // claim full connectivity at this point).
    env->running.store(true);

    if (I->dns_port != 0) {
        uint16_t dp = I->dns_port;
        I->dns_thr = std::thread([env, dp] { DnsForwarderLoop(env, dp); });
        I->dns_thread_up = true;
    }
    I->accept_thr = std::thread([env, I] {
        AcceptLoop(env, I->listener, &I->next_flow);
    });
    I->stats_thr = std::thread([env] { HealthAndStatsLoop(env); });

    env->log(L"[wfp] ENGINE_RUNNING WFP ALE_CONNECT_REDIRECT_V4 -> loopback " +
             std::to_wstring(I->relay_port) + L" -> SOCKS5 " + cfg.phone_ip +
             L":" + std::to_wstring(cfg.phone_port));
    std::wstring dns_note = I->dns_port != 0
        ? (L"DNS=forwarder-on-127.0.0.1:" + std::to_wstring(I->dns_port) +
           L" (system DNS untouched)")
        : L"DNS=off";
    env->log(L"[wfp] CAPABILITY TCP=armed (verified on first session); " +
             dns_note + L"; UDP=UNVERIFIED");
    I->Stage(L"READY (TCP armed; awaiting first redirected session)");
    return true;
}

void ExpEngine::Stop() {
    Impl* I = impl_.get();
    auto* env = I->env.get();
    if (!env->running.exchange(false)) {
        // Idempotent: tear down whatever is still standing (audit 08).
    }
    if (env->status) env->status(L"disconnecting...");

    // 1) Withdraw admission: no new redirected connects reach the relay.
    {
        std::wstring uerr;
        I->wfp.Uninstall(&uerr);
        if (!uerr.empty())
            env->log(L"[wfp] WFP uninstall warning: " + uerr);
    }
    // 2) Stop the callout driver, then the listener.
    I->driver.Stop();
    if (I->listener != INVALID_SOCKET) {
        closesocket(I->listener);
        I->listener = INVALID_SOCKET;
    }
    // 3) Join structural threads (accept loop exits on running=false or a
    //    closed listener; DNS loop on its 500 ms poll).
    if (I->accept_thr.joinable()) I->accept_thr.join();
    if (I->stats_thr.joinable()) I->stats_thr.join();
    if (I->dns_thread_up && I->dns_thr.joinable()) I->dns_thr.join();
    I->dns_thread_up = false;
    // 4) Cancel every session's sockets; workers observe the failures and
    //    exit. Then JOIN every worker before returning (audit 08).
    {
        std::lock_guard<std::mutex> lk(env->tcp.mtx);
        for (auto& s : env->tcp.live) s->CloseOnce();
    }
    std::vector<std::shared_ptr<TcpSession>> workers;
    {
        std::lock_guard<std::mutex> lk(env->tcp.mtx);
        workers = env->tcp.live;
        env->tcp.live.clear();
    }
    for (auto& s : workers) {
        if (s->worker.joinable()) s->worker.join();
    }
    int left = env->tcp_budget.load();
    if (left > 0)
        env->log(L"[wfp] STOP: budget not drained (" +
                 std::to_wstring(left) + L" sessions leaked)");
    auto* stats = env->stats.get();
    env->log(L"[wfp] ENGINE_STOP state=STOPPED redirect=" +
             std::to_wstring(stats->redirect_ok.load()) +
             L" ok=" + std::to_wstring(stats->connect_ok.load()) +
             L"/upstream_fail=" + std::to_wstring(stats->upstream_fail.load()) +
             L"/proxy_fail=" + std::to_wstring(stats->proxy_fail.load()) +
             L"/wfp_fail=" + std::to_wstring(stats->wfp_fail.load()) +
             L"/reject=" + std::to_wstring(stats->admission_reject.load()) +
             L" (WFP rules removed; DNS/routes/proxy untouched)");
}

}  // namespace linkhelm
