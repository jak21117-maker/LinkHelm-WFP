// LinkHelm-WFP — shared DNS wire helpers (moved out of exp_engine.cpp so the
// UI probe and protocol tests link the exact production implementation).
// Protocol logic unchanged from LinkHelm-exp v0.6.0.
#include "dns_shared.h"

#include <chrono>
#include <cstring>
#include <string>
#include <vector>

#include <winsock2.h>
#include <ws2tcpip.h>

namespace linkhelm {
namespace dns {

// Bounded walk over one (possibly compressed) domain name starting at off.
// Returns the offset AFTER the name in the stream, or -1 on malformed input:
// out-of-range data, a pointer that does not point strictly backwards inside
// the frame, reserved label types (top bits 01/10), or an over-nested name.
// Pointers are validated, never followed — the walk only needs where the
// name ends.
static int DnsSkipName(const uint8_t* d, size_t len, int off) {
    int guard = 0;
    while (off < (int)len) {
        uint8_t l = d[off];
        if (l == 0) return off + 1;
        if ((l & 0xC0) == 0xC0) {
            if (off + 1 >= (int)len) return -1;
            int target = ((l & 0x3F) << 8) | d[off + 1];
            if (target >= off) return -1;   // must point strictly backwards
            return off + 2;
        }
        if ((l & 0xC0) != 0x00) return -1;  // 0x40/0x80: reserved label types
        if (off + 1 + l > (int)len) return -1;
        off += 1 + l;
        if (++guard > 128) return -1;
    }
    return -1;
}

// Read one (possibly compressed) domain name into canonical form: labels
// joined by '.', lowercased per RFC 1035 sec 2.3.3 (0x20 case semantics are
// not significant in DNS comparisons). next_off receives the stream position
// after the name — where the following fixed-size field starts. Returns
// false on malformed input (same rules as DnsSkipName, plus jump caps).
static bool DnsReadName(const uint8_t* d, size_t len, int off,
                        std::string* out, int* next_off) {
    std::string name;
    int pos = off;
    int end = -1;   // stream position after the whole name
    for (int jumps = 0, labels = 0;;) {
        if (pos < 0 || pos >= (int)len) return false;
        uint8_t l = d[pos];
        if (l == 0) {
            if (end < 0) end = pos + 1;
            break;
        }
        if ((l & 0xC0) == 0xC0) {
            if (pos + 1 >= (int)len) return false;
            int target = ((l & 0x3F) << 8) | d[pos + 1];
            if (target >= pos) return false;   // must point strictly backwards
            if (end < 0) end = pos + 2;
            if (++jumps > 128) return false;   // pointer loop / over-nested
            pos = target;
            continue;
        }
        if ((l & 0xC0) != 0x00) return false;  // reserved label types
        if (pos + 1 + l > (int)len) return false;
        if (!name.empty()) name += '.';
        for (int i = 1; i <= l; ++i) {
            char c = static_cast<char>(d[pos + i]);
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
            name += c;
        }
        pos += 1 + l;
        if (++labels > 128 || name.size() > 255) return false;  // RFC 1035 caps
    }
    if (out) *out = std::move(name);
    if (next_off) *next_off = end;
    return true;
}



std::vector<uint8_t> BuildAQuery(uint16_t id, const char* name) {
    std::vector<uint8_t> q;
    if (name == nullptr) return q;
    const size_t len = std::strlen(name);
    if (len > 253) return q;
    q.reserve(12 + len + 6);
    q.push_back(static_cast<uint8_t>(id >> 8));
    q.push_back(static_cast<uint8_t>(id & 0xFF));
    q.push_back(0x01); q.push_back(0x00);   // RD=1, opcode=QUERY
    q.push_back(0x00); q.push_back(0x01);   // QDCOUNT=1
    for (int i = 0; i < 6; ++i) q.push_back(0x00);
    size_t begin = 0;
    while (begin < len) {
        size_t dot = std::strlen(name + begin);
        const char* p = std::strchr(name + begin, '.');
        size_t label = p ? static_cast<size_t>(p - (name + begin)) : dot;
        if (label == 0 || label > 63) return {};
        q.push_back(static_cast<uint8_t>(label));
        q.insert(q.end(), name + begin, name + begin + label);
        begin += label;
        if (!p) break;
        ++begin;
    }
    q.push_back(0x00);                      // root label
    q.push_back(0x00); q.push_back(0x01);   // QTYPE=A
    q.push_back(0x00); q.push_back(0x01);   // QCLASS=IN
    return q;
}

MatchResult MatchReply(const uint8_t* r, size_t rn,
                       const uint8_t* q, size_t qn) {
    MatchResult out;
    if (r == nullptr || q == nullptr || rn < 12 || qn < 12) return out;
    if (r[0] != q[0] || r[1] != q[1]) {
        out.verdict = Verdict::Unmatched;
        return out;
    }
    const uint16_t rf = ReadU16(r + 2), qf = ReadU16(q + 2);
    if ((rf & 0x8000) == 0 || (rf & 0x7800) != (qf & 0x7800)) return out;
    const uint16_t rqd = ReadU16(r + 4), qqd = ReadU16(q + 4);
    if (rqd != qqd || qqd < 1) return out;
    int roff = 12, qoff = 12;
    std::string rname, qname;
    for (uint16_t i = 0; i < qqd; ++i) {
        if (!DnsReadName(r, rn, roff, &rname, &roff) ||
            roff < 0 || roff + 4 > static_cast<int>(rn)) return out;
        if (!DnsReadName(q, qn, qoff, &qname, &qoff) ||
            qoff < 0 || qoff + 4 > static_cast<int>(qn)) return out;
        if (rname != qname || ReadU16(r + roff) != ReadU16(q + qoff) ||
            ReadU16(r + roff + 2) != ReadU16(q + qoff + 2)) {
            out.verdict = Verdict::Unmatched;
            return out;
        }
        roff += 4;
        qoff += 4;
    }
    out.rcode = rf & 0x0F;
    out.truncated = (rf & 0x0200) != 0;          // TC flag
    out.answer_count = static_cast<int>(ReadU16(r + 6));  // ANCOUNT
    out.verdict = out.rcode == 0 ? Verdict::Ok : Verdict::Refused;
    return out;
}

ProbeOutcome ProbeUdp(const std::vector<std::string>& servers, uint16_t id,
                      int total_timeout_ms) {
    ProbeOutcome out;
    if (servers.empty()) { out.reason = "no_candidates"; return out; }
    const auto query = BuildAQuery(id);
    if (query.empty()) { out.reason = "bad_query"; return out; }
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(total_timeout_ms);
    for (size_t i = 0; i < servers.size(); ++i) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) { out.reason = "timeout"; break; }
        int budget = static_cast<int>(std::chrono::duration_cast<
            std::chrono::milliseconds>(deadline - now).count()) /
            static_cast<int>(servers.size() - i);
        if (budget < 1500) budget = 1500;
        const auto stop = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(budget);
        SOCKET s = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s == INVALID_SOCKET) { out.reason = "socket_error"; continue; }
        sockaddr_in target{};
        target.sin_family = AF_INET;
        target.sin_port = htons(dns::kPort);
        if (inet_pton(AF_INET, servers[i].c_str(), &target.sin_addr) != 1) {
            closesocket(s); out.reason = "bad_candidate"; continue;
        }
        out.server = servers[i];
        if (sendto(s, reinterpret_cast<const char*>(query.data()),
                   static_cast<int>(query.size()), 0,
                   reinterpret_cast<sockaddr*>(&target), sizeof(target)) !=
            static_cast<int>(query.size())) {
            closesocket(s); out.reason = "send_error"; continue;
        }
        uint8_t buf[2048];
        for (;;) {
            const auto left_ms = std::chrono::duration_cast<
                std::chrono::milliseconds>(stop - std::chrono::steady_clock::now()).count();
            if (left_ms <= 0) { out.reason = "timeout"; break; }
            fd_set rd;
            FD_ZERO(&rd); FD_SET(s, &rd);
            timeval tv{static_cast<long>(left_ms / 1000),
                       static_cast<long>((left_ms % 1000) * 1000)};
            const int n = select(0, &rd, nullptr, nullptr, &tv);
            if (n <= 0) { out.reason = "timeout"; break; }
            sockaddr_in from{};
            int fl = sizeof(from);
            const int got = recvfrom(s, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                                     reinterpret_cast<sockaddr*>(&from), &fl);
            if (got < 12) { out.reason = "short_reply"; continue; }
            if (from.sin_addr.S_un.S_addr != target.sin_addr.S_un.S_addr ||
                from.sin_port != target.sin_port) { out.reason = "unexpected_source"; continue; }
            const MatchResult m = MatchReply(buf, static_cast<size_t>(got),
                                             query.data(), query.size());
            if (m.verdict == Verdict::Ok) {
                out.ok = true;
                out.reason = "ok";
                out.rcode = 0;
                out.latency_ms = static_cast<int>(std::chrono::duration_cast<
                    std::chrono::milliseconds>(std::chrono::steady_clock::now() - now).count());
                closesocket(s);
                return out;
            }
            out.reason = m.verdict == Verdict::Refused ? "refused" :
                         m.verdict == Verdict::Unmatched ? "unmatched" : "invalid";
            out.rcode = m.rcode;
        }
        closesocket(s);
        if (out.ok) break;
    }
    return out;
}


}  // namespace dns
}  // namespace linkhelm
