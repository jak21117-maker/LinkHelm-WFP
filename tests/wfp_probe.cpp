// LinkHelm-WFP read-only diagnostics. Never installs/deletes WFP objects and
// never starts/stops the driver: this is the replacement for the old
// driver_probe.exe, which was WinDivert-specific.
#include "../shared/linkhelm_wfp.h"
#include <windows.h>

#include <cstdio>
#include <string>

int main() {
    std::printf("=== LinkHelm-WFP read-only probe ===\n");
    // Open the existing device only. If the service is not running, report it
    // without changing system state.
    HANDLE h = CreateFileA(LINKHELM_WFP_DEVICE_PATH, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        std::printf("driver: NOT RUNNING (Win32 %lu)\n", GetLastError());
        std::printf("Install a signed LinkHelmWfp.sys and start LinkHelm-WFP first.\n");
        return 0;
    }
    // Status query only; never write configuration or touch WFP objects.
    LINKHELM_WFP_STATUS st{};
    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(h, LINKHELM_IOCTL_GET_STATUS, nullptr, 0,
                              &st, sizeof(st), &bytes, nullptr);
    std::printf("driver: RUNNING, ioctl=%s\n", ok ? "ok" : "failed");
    if (ok) {
        std::printf("version=%u.%u callout_registered=%lu redirects=%llu failures=%llu\n",
                    st.version >> 16, st.version & 0xFFFF,
                    st.callout_registered,
                    (unsigned long long)st.redirects,
                    (unsigned long long)st.failures);
    }
    CloseHandle(h);
    return 0;
}
