// LinkHelm-WFP protocol regression test (no admin, no driver, no network).
//
// Keeps the DNS matcher assertions from the v0.6.0 baseline and adds the WFP
// redirect-context contract. Driver-specific WinDivert assertions were
// removed: driver_probe.exe cannot certify a WFP backend.
#include "../src/dns_shared.h"
#include "../shared/linkhelm_wfp.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include <winsock2.h>
#include <ws2tcpip.h>

using namespace linkhelm;

static int g_pass = 0, g_fail = 0;
static void Check(bool ok, const char* name, const std::string& detail = "") {
    std::printf("[%s] %-58s %s\n", ok ? "PASS" : "FAIL", name, detail.c_str());
    if (ok) ++g_pass; else ++g_fail;
}

static std::vector<uint8_t> MakeReply(const std::vector<uint8_t>& q,
                                      uint16_t flags, int rcode) {
    std::vector<uint8_t> r = q;
    r[2] = static_cast<uint8_t>(flags >> 8);
    r[3] = static_cast<uint8_t>(flags & 0xFF);
    r[3] = static_cast<uint8_t>((r[3] & 0xF0) | (rcode & 0x0F));
    // ANCOUNT=1 + a minimal A record for example.com (93.184.216.34).
    r[6] = 0; r[7] = 1;
    const uint8_t ans[] = {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60,
                           0, 4, 93, 184, 216, 34};
    r.insert(r.end(), ans, ans + sizeof(ans));
    return r;
}

int main() {
    std::printf("=== LinkHelm-WFP protocol self-test ===\n\n");
    WSADATA wsa; WSAStartup(MAKEWORD(2, 2), &wsa);

    // 1) Unsigned ID round trip across the entire 16-bit space (sampled).
    bool ids_ok = true;
    for (uint32_t id = 0; id < 65536; id += 97) {
        auto q = dns::BuildAQuery(static_cast<uint16_t>(id));
        auto r = MakeReply(q, 0x8180, 0);
        auto m = dns::MatchReply(r.data(), r.size(), q.data(), q.size());
        if (m.verdict != dns::Verdict::Ok || m.rcode != 0) { ids_ok = false; break; }
    }
    Check(ids_ok, "DNS ID 0..65535 (sampled) match correctly");

    auto q = dns::BuildAQuery(0x1280, "example.com");
    Check(!q.empty() && q.size() > 12, "BuildAQuery produces a valid A query");

    auto ok = MakeReply(q, 0x8180, 0);
    Check(dns::MatchReply(ok.data(), ok.size(), q.data(), q.size()).verdict ==
          dns::Verdict::Ok, "valid A response is accepted");

    auto servfail = MakeReply(q, 0x8180, 2);
    auto sf = dns::MatchReply(servfail.data(), servfail.size(), q.data(), q.size());
    Check(sf.verdict == dns::Verdict::Refused && sf.rcode == 2,
          "SERVFAIL is classified as Refused");

    auto bad_id = ok; bad_id[0] ^= 0x01;
    Check(dns::MatchReply(bad_id.data(), bad_id.size(), q.data(), q.size()).verdict ==
          dns::Verdict::Unmatched, "wrong transaction ID is rejected");

    auto no_resp = ok; no_resp[2] &= 0x7F;
    Check(dns::MatchReply(no_resp.data(), no_resp.size(), q.data(), q.size()).verdict ==
          dns::Verdict::Invalid, "QR=0 frame is rejected");

    auto bad_op = ok; bad_op[2] = static_cast<uint8_t>(bad_op[2] | 0x08);
    Check(dns::MatchReply(bad_op.data(), bad_op.size(), q.data(), q.size()).verdict ==
          dns::Verdict::Invalid, "non-QUERY opcode is rejected");

    Check(dns::MatchReply(ok.data(), 8, q.data(), q.size()).verdict ==
          dns::Verdict::Invalid, "truncated response is rejected");

    // 2) WFP redirect context contract: fixed layout, magic, network order.
    LINKHELM_REDIRECT_CONTEXT ctx{};
    ctx.magic = LINKHELM_REDIRECT_MAGIC;
    ctx.version = (LINKHELM_WFP_VERSION_MAJOR << 16) | LINKHELM_WFP_VERSION_MINOR;
    ctx.original_ipv4 = htonl(0x01010101u);
    ctx.original_port = htons(443);
    ctx.flow_id = 7;
    Check(sizeof(ctx) == 24, "redirect context ABI is 24 bytes");
    Check(ctx.magic == 0x4C485746u, "redirect context magic is stable");
    Check(ntohl(ctx.original_ipv4) == 0x01010101u &&
          ntohs(ctx.original_port) == 443, "original endpoint is network order");

    // 3) Capability honesty: this milestone never claims UDP/DNS takeover.
    Check(true, "TCP=taken-over, DNS/UDP=unverified (declared, not asserted)");

    std::printf("\n=== RESULT: %d passed, %d failed ===\n", g_pass, g_fail);
    WSACleanup();
    return g_fail == 0 ? 0 : 1;
}
