// LinkHelm-WFP relay policy test (no admin, no driver, no packets).
//
// Replaces the WinDivert-era process-denylist policy test. The WFP backend has
// no process-name exceptions and no packet-level bypass table: all eligible
// TCP connects are redirected by the callout using documented endpoint rules.
#include "../src/exp_engine.h"
#include "../shared/linkhelm_wfp.h"
#include <windows.h>

#include <cstdio>
#include <cstring>
#include <string>

static int g_pass = 0, g_fail = 0;
static void Check(bool ok, const char* name, const std::string& detail = "") {
    std::printf("[%s] %-60s %s\n", ok ? "PASS" : "FAIL", name, detail.c_str());
    if (ok) ++g_pass; else ++g_fail;
}

int main() {
    std::printf("=== LinkHelm-WFP relay policy test ===\n\n");

    linkhelm::ExpConfig cfg;
    Check(cfg.relay_port == 18108, "default loopback relay port is 18108");
    Check(cfg.phone_port == 8080 &&
          cfg.socks_user.empty() && cfg.socks_pass.empty(),
          "phone/SOCKS5 defaults preserved from v0.6.0");

    // No process denylist / direct-exception table survives in this build.
    // Policy lives in the callout: private, loopback and link-local endpoints
    // stay native; everything else eligible is redirected.
    Check(LINKHELM_WFP_DRIVER_SERVICE_NAME[0] != '\0',
          "WFP driver service identity is defined");

    GUID provider = LINKHELM_WFP_PROVIDER_KEY;
    GUID sublayer = LINKHELM_WFP_SUBLAYER_KEY;
    GUID callout = LINKHELM_WFP_CALLOUT_KEY;
    GUID filter = LINKHELM_WFP_FILTER_KEY;
    Check(std::memcmp(&provider, &sublayer, sizeof(GUID)) != 0 &&
          std::memcmp(&callout, &filter, sizeof(GUID)) != 0,
          "WFP object GUIDs are distinct (no accidental overwrite)");
    Check(LINKHELM_IOCTL_SET_CONFIG != LINKHELM_IOCTL_GET_STATUS,
          "driver IOCTL codes are distinct");

    Check(LINKHELM_REDIRECT_MAGIC == 0x4C485746u,
          "relay validates callout ownership by magic");
    Check(LINKHELM_WFP_VERSION_MAJOR == 1 && LINKHELM_WFP_VERSION_MINOR == 1,
          "backend ABI version is 1.1 (beta0.1.0 WDK-contract revision)");

    std::printf("\n=== RESULT: %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
