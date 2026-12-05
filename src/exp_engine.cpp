// LinkHelm-WFP — WFP connect-redirect relay implementation (MIT).
//
// No packet capture, no injection, no NAT reflection. The kernel callout hands
// us an accepted connection plus a redirect context containing the original
// IPv4 destination; we dial the existing phone SOCKS5 service and pump bytes.
// DNS and ordinary UDP are explicitly NOT claimed in this milestone.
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

struct TcpSession {
    std::atomic<SOCKET> client{INVALID_SOCKET};
    std::atomic<SOCKET> remote{INVALID_SOCKET};
    std::atomic<bool> finalized{false};
    std::atomic<bool> want_reset{false};
    std::atomic<uint64_t> up{0};
    std::atomic<uint64_t> down{0};
    uint64_t flow_id = 0;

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

// One direction of a session. Clean EOF propagates a half-close; a hard error
// tears down both legs so the sibling pump unblocks immediately.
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
            if (e == WSAETIMEDOUT || e == WSAEWOULDBLOCK) continue;
            return;                   // Stop / hard failure unwinds the peer
        }
    }
}

struct TcpRegistry {
    std::mutex mtx;
    std::vector<std::shared_ptr<TcpSession>> live;
};

struct EngineStats {
    std::atomic<uint64_t> socks_ok{0};
    std::atomic<uint64_t> socks_fail{0};
    std::atomic<uint64_t> redirect_ok{0};
    std::atomic<uint64_t> redirect_reject{0};
    std::atomic<uint64_t> bytes_up{0};
    std::atomic<uint64_t> bytes_down{0};
    std::atomic<uint64_t> cancel{0};
};

// Winsock IOCTL query pattern: first call returns the required byte count in
// a ULONG, second call returns the opaque buffer. Never treat a missing
// redirect context as a plain connection -- fail closed.
bool QueryRedirectIoctl(SOCKET s, DWORD code, std::vector<uint8_t>* out) {
    DWORD need = 0, got = 0;
    if (WSAIoctl(s, code, nullptr, 0, &need, sizeof(need), &got,
                 nullptr, nullptr) != 0 || need == 0 || need > 64 * 1024)
        return false;
    out->assign(need, 0);
    got = 0;
    if (WSAIoctl(s, code, nullptr, 0, out->data(), need, &got,
                 nullptr, nullptr) != 0 || got == 0) return false;
    out->resize(got);
    return true;
}

bool ParseRedirectContext(const std::vector<uint8_t>& buf,
                          LINKHELM_REDIRECT_CONTEXT* ctx) {
    if (buf.size() < sizeof(LINKHELM_REDIRECT_CONTEXT)) return false;
    std::memcpy(ctx, buf.data(), sizeof(*ctx));
    return ctx->magic == LINKHELM_REDIRECT_MAGIC &&
           ctx->original_ipv4 != 0 && ctx->original_port != 0;
}

}  // namespace

// ------------------------------------------------------------------- Impl
struct ExpEngine::Impl {
    ExpConfig cfg;
    LogFn log;
    StateFn status;

    std::atomic<bool> running{false};
    enum State { kStarting = 0, kRunning = 1, kFaulted = 2, kStopped = 3 };
    std::atomic<int> state{kStarting};

    SOCKET listener = INVALID_SOCKET;
    uint16_t relay_port = kDefaultRelayPort;
    std::string phone8;
    uint16_t phone_port_h = 8080;
    uint32_t phone_net = 0;
    ExpAuth auth;

    WfpDriverController driver;
    WfpBackend wfp;
    TcpRegistry tcp_reg;
    std::atomic<int> tcp_budget{0};
    std::atomic<uint64_t> next_flow{1};
    std::shared_ptr<EngineStats> stats{new EngineStats()};

    std::thread accept_thr, stats_thr;

    void SetFault(const std::wstring& why) {
        state.store(kFaulted);
        log(L"[wfp] ENGINE_FAULT " + why);
        status(L"FAULTED: " + why + L" (disconnect and reconnect)");
    }

    void AcceptLoop();
    void StatsLoop();
    void FinalizeSession(const std::shared_ptr<TcpSession>& sess);
};

void ExpEngine::Impl::StatsLoop() {
    while (running.load()) {
        for (int i = 0; i < 60 && running.load(); ++i)
            std::this_thread::sleep_for(std::chrono::seconds(1));
        if (!running.load()) break;
        auto st = stats;
        log(L"[wfp] STATS redirect=" + std::to_wstring(st->redirect_ok.load()) +
            L"/" + std::to_wstring(st->redirect_reject.load()) +
            L" socks=" + std::to_wstring(st->socks_ok.load()) + L"/" +
            std::to_wstring(st->socks_fail.load()) +
            L" bytes^=" + std::to_wstring(st->bytes_up.load()) +
            L" bytesv=" + std::to_wstring(st->bytes_down.load()) +
            L" TCP=" + std::to_wstring(tcp_budget.load()) +
            L" DNS=unverified UDP=unverified");
    }
}

void ExpEngine::Impl::AcceptLoop() {
    while (running.load()) {
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(listener, &rd);
        timeval tv{0, 300 * 1000};
        int n = select(0, &rd, nullptr, nullptr, &tv);
        if (n == 0) continue;
        if (n < 0) {
            if (!running.load() || listener == INVALID_SOCKET) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            continue;
        }
        sockaddr_in ca{};
        int cl = sizeof(ca);
        SOCKET cs = accept(listener, reinterpret_cast<sockaddr*>(&ca), &cl);
        if (cs == INVALID_SOCKET) {
            if (!running.load() || listener == INVALID_SOCKET) break;
            continue;
        }
        // Recover the original destination from the WFP redirect context.
        // A plain connection (no context) is refused: never silently direct.
        std::vector<uint8_t> records, context_buf;
        LINKHELM_REDIRECT_CONTEXT ctx{};
        bool valid =
            QueryRedirectIoctl(cs, SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS,
                               &records) &&
            QueryRedirectIoctl(cs, SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT,
                               &context_buf) &&
            ParseRedirectContext(context_buf, &ctx);
        uint64_t flow = next_flow.fetch_add(1);
        if (!valid) {
            stats->redirect_reject.fetch_add(1);
            log(L"[wfp] #" + std::to_wstring(flow) +
                L" refused: missing/invalid redirect context (no direct egress)");
            ResetClose(cs);
            continue;
        }
        if (!TryAcquireBudget(tcp_budget, kTcpSessionCap)) {
            stats->redirect_reject.fetch_add(1);
            log(L"[wfp] TCP session cap reached, refusing flow #" +
                std::to_wstring(flow));
            ResetClose(cs);
            continue;
        }
        stats->redirect_ok.fetch_add(1);

        auto sess = std::make_shared<TcpSession>();
        sess->client.store(cs);
        sess->flow_id = flow;
        {
            std::lock_guard<std::mutex> lk(tcp_reg.mtx);
            tcp_reg.live.push_back(sess);
        }
        std::thread([this, sess, records, ctx, flow]() mutable {
            const uint32_t dst_ip = ctx.original_ipv4;      // network order
            const uint16_t dst_port = ctx.original_port;    // network order
            std::string err;
            SOCKET remote = INVALID_SOCKET;
            if (running.load()) {
                remote = ExpSocks5TcpConnect(phone8, phone_port_h, auth,
                                            dst_ip, dst_port, &err);
            }
            if (remote == INVALID_SOCKET) {
                if (!running.load()) stats->cancel.fetch_add(1);
                else {
                    stats->socks_fail.fetch_add(1);
                    log(L"[wfp] #" + std::to_wstring(flow) + L" SOCKS5 failed: " +
                        FromUtf8(err) + L" -> " + IpW(dst_ip) + L":" +
                        std::to_wstring(ntohs(dst_port)));
                }
                sess->want_reset.store(true);
                FinalizeSession(sess);
                return;
            }
            // Mandatory WFP bookkeeping: relate the proxy socket to the
            // original redirected connection (Microsoft connect-redirect
            // contract). Without it the flow can be blocked or loop.
            DWORD bytes = 0;
            if (WSAIoctl(remote, SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS,
                         records.data(), static_cast<DWORD>(records.size()),
                         nullptr, 0, &bytes, nullptr, nullptr) != 0) {
                log(L"[wfp] #" + std::to_wstring(flow) +
                    L" SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS failed (WSA " +
                    std::to_wstring(WSAGetLastError()) + L")");
                closesocket(remote);
                sess->want_reset.store(true);
                FinalizeSession(sess);
                return;
            }
            sess->remote.store(remote);
            stats->socks_ok.fetch_add(1);
            ConfigureRelaySocket(sess->client.load(), true);
            ConfigureRelaySocket(remote, true);
            std::thread a(Pump, sess.get(), 0);
            std::thread b(Pump, sess.get(), 1);
            a.join();
            b.join();
            stats->bytes_up.fetch_add(sess->up.load());
            stats->bytes_down.fetch_add(sess->down.load());
            FinalizeSession(sess);
        }).detach();
    }
}

void ExpEngine::Impl::FinalizeSession(
    const std::shared_ptr<TcpSession>& sess) {
    if (sess->finalized.exchange(true)) return;
    {
        std::lock_guard<std::mutex> lk(tcp_reg.mtx);
        for (auto it = tcp_reg.live.begin(); it != tcp_reg.live.end(); ++it) {
            if (it->get() == sess.get()) { tcp_reg.live.erase(it); break; }
        }
    }
    sess->CloseOnce();
    tcp_budget.fetch_sub(1);
}

ExpEngine::ExpEngine(LogFn log, StateFn status)
    : impl_{new Impl} {
    impl_->log = std::move(log);
    impl_->status = std::move(status);
}

ExpEngine::~ExpEngine() { Stop(); }

bool ExpEngine::Start(const ExpConfig& cfg, std::wstring* error) {
    Impl* I = impl_.get();
    if (I->running.load()) {
        if (error) *error = L"engine already running";
        return false;
    }
    I->cfg = cfg;
    I->state.store(Impl::kStarting);
    I->phone8 = ToUtf8(cfg.phone_ip);
    I->phone_port_h = static_cast<uint16_t>(cfg.phone_port);
    I->phone_net = IpToNet(I->phone8);
    I->auth.user = ToUtf8(cfg.socks_user);
    I->auth.pass = ToUtf8(cfg.socks_pass);
    I->relay_port = cfg.relay_port > 0
                        ? static_cast<uint16_t>(cfg.relay_port)
                        : kDefaultRelayPort;

    if (I->phone8.empty() || cfg.phone_port <= 0 || I->phone_net == 0) {
        if (error) *error = L"invalid phone IP/port";
        return false;
    }

    I->status(L"Checking phone SOCKS5 auth...");
    std::string perr;
    if (!ExpSocks5Precheck(I->phone8, I->phone_port_h, I->auth, &perr)) {
        if (error) *error = L"phone SOCKS5 preflight failed: " + FromUtf8(perr);
        return false;
    }
    I->log(L"[wfp] SOCKS5 auth ok " + cfg.phone_ip + L":" +
           std::to_wstring(cfg.phone_port));

    // G0: prove the phone reaches the public Internet, not only TCP:8080.
    I->status(L"Verifying phone egress (G0)...");
    SOCKET g = ExpSocks5TcpConnect(I->phone8, I->phone_port_h, I->auth,
                                  IpToNet(dns::kDefaultResolver), htons(dns::kPort),
                                  &perr);
    if (g == INVALID_SOCKET) {
        if (error) *error = L"G0 egress check FAILED: " + FromUtf8(perr) +
                            L" (verify phone uplink first)";
        return false;
    }
    closesocket(g);
    I->log(L"[wfp] G0 egress check passed");

    // Read-only route snapshot. No route, DNS or system proxy mutation.
    MIB_IPFORWARDROW phone_row{};
    if (GetBestRoute(I->phone_net, 0, &phone_row) != NO_ERROR) {
        if (error) *error = L"no route to phone " + cfg.phone_ip +
                            L" (Wi-Fi Direct not connected?)";
        return false;
    }
    I->log(L"[wfp] route snapshot: phone ifIndex=" +
           std::to_wstring(phone_row.dwForwardIfIndex) +
           L" (read-only; system DNS/routes/proxy untouched)");

    // Loopback relay listener. Only the WFP callout should feed it.
    I->listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (I->listener == INVALID_SOCKET) {
        if (error) *error = L"relay listener creation failed";
        return false;
    }
    sockaddr_in la{};
    la.sin_family = AF_INET;
    la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    la.sin_port = htons(I->relay_port);
    if (bind(I->listener, reinterpret_cast<sockaddr*>(&la), sizeof(la)) ==
            SOCKET_ERROR ||
        listen(I->listener, SOMAXCONN) == SOCKET_ERROR) {
        if (error) *error = L"relay listener bind/listen failed on port " +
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

    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring dir(self);
    size_t slash = dir.rfind(L'\\');
    if (slash != std::wstring::npos) dir = dir.substr(0, slash);

    I->status(L"Starting LinkHelm WFP driver...");
    uint64_t callout_id = 0;
    std::wstring derr;
    if (!I->driver.Start(dir, &derr) ||
        !I->driver.Configure(static_cast<uint32_t>(GetCurrentProcessId()),
                             htons(I->relay_port), &callout_id, &derr)) {
        if (error) *error = L"WFP driver unavailable: " + derr +
                            L" (install a signed LinkHelmWfp.sys next to the exe)";
        Stop();
        return false;
    }
    I->status(L"Installing WFP redirect filter...");
    std::wstring werr;
    if (!I->wfp.Install(callout_id, &werr)) {
        if (error) *error = werr;
        Stop();
        return false;
    }

    I->running.store(true);
    I->state.store(Impl::kRunning);
    I->accept_thr = std::thread([I] { I->AcceptLoop(); });
    I->stats_thr = std::thread([I] { I->StatsLoop(); });
    I->log(L"[wfp] ENGINE_RUNNING WFP ALE_CONNECT_REDIRECT_V4 -> loopback " +
           std::to_wstring(I->relay_port) + L" -> SOCKS5 " + cfg.phone_ip +
           L":" + std::to_wstring(cfg.phone_port));
    I->log(L"[wfp] CAPABILITY TCP=taken-over; DNS=UNVERIFIED; UDP=UNVERIFIED; "
           L"system DNS/routes/proxy unchanged");
    I->status(L"connected (TCP WFP takeover; DNS/UDP unverified)");
    return true;
}

void ExpEngine::Stop() {
    Impl* I = impl_.get();
    if (!I) return;
    I->running.store(false);
    I->state.store(Impl::kStopped);
    I->status(L"disconnecting...");

    // 1) Withdraw our WFP objects first: no new redirected connects.
    I->wfp.Uninstall();
    // 2) Stop the callout driver, then the listener.
    I->driver.Stop();
    if (I->listener != INVALID_SOCKET) {
        closesocket(I->listener);
        I->listener = INVALID_SOCKET;
    }
    // 3) Join structural threads.
    if (I->accept_thr.joinable()) I->accept_thr.join();
    if (I->stats_thr.joinable()) I->stats_thr.join();
    // 4) Close live sessions so detached pumps exit, wait for budget drain.
    {
        std::lock_guard<std::mutex> lk(I->tcp_reg.mtx);
        for (auto& s : I->tcp_reg.live) s->CloseOnce();
    }
    for (int i = 0; i < 50 && I->tcp_budget.load() > 0; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    int left = I->tcp_budget.load();
    if (left > 0)
        I->log(L"[wfp] STOP: TCP budget not drained (" +
               std::to_wstring(left) + L" tasks still live)");
    {
        std::lock_guard<std::mutex> lk(I->tcp_reg.mtx);
        I->tcp_reg.live.clear();
    }
    auto st = I->stats;
    I->log(L"[wfp] ENGINE_STOP state=STOPPED redirect=" +
           std::to_wstring(st->redirect_ok.load()) + L"/" +
           std::to_wstring(st->redirect_reject.load()) +
           L" socks=" + std::to_wstring(st->socks_ok.load()) + L"/" +
           std::to_wstring(st->socks_fail.load()) +
           L" (WFP rules removed; DNS/routes/proxy untouched)");
}

}  // namespace linkhelm
