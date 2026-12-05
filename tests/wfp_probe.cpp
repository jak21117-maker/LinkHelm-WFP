// LinkHelm-WFP read-only diagnostics (beta0.1.0).
// Never installs/deletes WFP objects and never starts/stops the driver.
// Uses WfpDriverController::Diagnose to distinguish (audit 05):
//   SCM availability / .sys presence / installed service + ImagePath /
//   service state / device accessibility / driver-reported ABI version.
#include "../src/wfp_driver.h"
#include "../shared/linkhelm_wfp.h"

#include <windows.h>

#include <cstdio>
#include <string>

int main() {
    std::printf("=== LinkHelm-WFP read-only probe ===\n");
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring dir(self);
    size_t slash = dir.rfind(L'\\');
    if (slash != std::wstring::npos) dir = dir.substr(0, slash);

    linkhelm::WfpDriverController ctl;
    auto d = ctl.Diagnose(dir);

    std::printf("scm: %s\n", d.scm_ok ? "ok" : "unavailable (not admin?)");
    std::printf("sys file: %s (%ls)\n",
                d.sys_file_exists ? "present" : "MISSING", d.sys_path.c_str());
    if (d.service_exists) {
        std::printf("service: exists, state=%lu, image=%ls\n",
                    d.service_status, d.service_image.c_str());
    } else {
        std::printf("service: not installed\n");
    }
    if (d.device_openable) {
        std::printf("device: openable, ABI version=%u.%u\n",
                    d.abi_version >> 16, d.abi_version & 0xFFFF);
    } else {
        std::printf("device: not openable (Win32 %lu)\n",
                    (unsigned long)d.device_open_error);
    }

    if (!d.sys_file_exists) {
        std::printf("\n=> Build LinkHelmWfp.sys with VS+WDK (driver/linkhelmwfp)\n");
        std::printf("   and place it next to the exe.\n");
    } else if (!d.service_exists) {
        std::printf("\n=> Service not installed yet; it is created on first\n");
        std::printf("   Start (requires admin).\n");
    } else if (!d.device_openable) {
        std::printf("\n=> Service installed but device not accessible; check\n");
        std::printf("   service state and signature policy.\n");
    } else {
        std::printf("\n=> Driver reachable; LinkHelm-WFP can configure it.\n");
    }
    return 0;
}
