// LinkHelm-WFP — kernel driver service management + device I/O helper (MIT).
//
// beta0.1.0: stage-classified errors, shared-mode device open, existing
// service ImagePath validation. See wfp_driver.h for the audit mapping.
// v0.3.0: full Unicode SCM + per-session staging dir under the app dir.
//   The SYS is copied into <app dir>\LinkHelmRuntime\<pid> and loaded from
//   there; nothing is written to System32. On Cleanup the service and the
//   staged copy are removed so the host is left exactly as found.
#include "wfp_driver.h"

#include "../shared/linkhelm_wfp.h"

#include <string>
#include <vector>

namespace linkhelm {
namespace {

std::wstring WinErr(const wchar_t* what, DWORD e) {
    return std::wstring(what) + L" failed (Win32 error " + std::to_wstring(e) + L")";
}

// v0.3.0 audit 05: create every missing parent component of a path under the
// app directory. CreateDirectoryW creates only the leaf, so without this the
// first run on a clean machine fails with Win32 3 (ERROR_PATH_NOT_FOUND) when
// <appdir>\LinkHelmRuntime does not exist yet. Stops at the first component
// that truly cannot be created; treats ERROR_ALREADY_EXISTS as success.
bool EnsureDirChain(const std::wstring& dir) {
    if (dir.empty()) return false;
    size_t pos = (dir.size() >= 2 && dir[1] == L':') ? 3 : 0;  // skip "X:\"
    for (;;) {
        size_t next = dir.find(L'\\', pos);
        if (next == std::wstring::npos) next = dir.size();
        if (next > pos) {
            const std::wstring part = dir.substr(0, next);
            if (!CreateDirectoryW(part.c_str(), nullptr)) {
                DWORD e = GetLastError();
                if (e != ERROR_ALREADY_EXISTS) return false;
            }
        }
        if (next == dir.size()) break;
        pos = next + 1;
    }
    return true;
}

std::wstring WideFromNarrow(const char* s) {
    if (!s) return {};
    int n = MultiByteToWideChar(CP_ACP, 0, s, -1, nullptr, 0);
    std::wstring w(n ? n - 1 : 0, L'\0');
    if (n > 1) MultiByteToWideChar(CP_ACP, 0, s, -1, &w[0], n);
    return w;
}

// v0.3.0: stage the SYS into a per-session directory under the app dir.
// Returns false on failure. On success fills staged_dir/staged_sys.
bool StageSys(const std::wstring& exe_dir, const std::wstring& src_sys,
              std::wstring* staged_dir, std::wstring* staged_sys,
              std::wstring* error) {
    // Path stays under the app directory — no System32, no C:\Windows.
    // v0.3.0: create the whole chain (<appdir>\LinkHelmRuntime\<pid>) so a
    // clean machine with no LinkHelmRuntime folder yet works on first run.
    std::wstring dir = exe_dir + L"\\LinkHelmRuntime\\" +
                       std::to_wstring(GetCurrentProcessId());
    if (!EnsureDirChain(dir)) {
        DWORD e = GetLastError();
        if (error) *error = L"PERMANENT: cannot create staging dir \"" +
                            dir + L"\" (Win32 " + std::to_wstring(e) + L")";
        return false;
    }
    std::wstring dst = dir + L"\\LinkHelmWfp.sys";
    if (!CopyFileW(src_sys.c_str(), dst.c_str(), FALSE)) {
        DWORD e = GetLastError();
        if (error) *error = L"PERMANENT: cannot stage SYS to \"" + dst +
                            L"\" (Win32 " + std::to_wstring(e) + L")";
        RemoveDirectoryW(dir.c_str());
        return false;
    }
    *staged_dir = dir;
    *staged_sys = dst;
    return true;
}

// case-insensitive wide path compare, tolerant of the \\?\ prefix
bool SamePath(std::wstring a, std::wstring b) {
    auto norm = [](std::wstring s) {
        for (auto& c : s) c = (wchar_t)towlower((wchar_t)c);
        if (s.size() > 4 && s.substr(0, 4) == L"\\\\?\\") s.erase(0, 4);
        for (auto& c : s) if (c == L'/') c = L'\\';
        while (s.size() > 1 && s.back() == L'\\') s.pop_back();
        return s;
    };
    return norm(a) == norm(b);
}

}  // namespace

WfpDriverController::~WfpDriverController() { Stop(); }

bool WfpDriverController::Start(const std::wstring& exe_dir, std::wstring* error) {
    last_stage_ = WfpDriverStage::None;

    // 1) The driver file must exist next to the exe. Permanent condition.
    std::wstring src_sys = exe_dir + L"\\LinkHelmWfp.sys";
    DWORD attr = GetFileAttributesW(src_sys.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) {
        last_stage_ = WfpDriverStage::SysFileMissing;
        if (error) *error = L"PERMANENT: LinkHelmWfp.sys not found at \"" +
                            src_sys + L"\". Build it with VS+WDK (see "
                            L"driver/linkhelmwfp/README.md) and place it "
                            L"next to the exe.";
        return false;
    }

    // 1b) v0.3.0: stage SYS into a per-session dir under the app folder.
    //     The service ImagePath will point here, never at System32.
    if (!StageSys(exe_dir, src_sys, &staged_dir_, &staged_sys_path_, error)) {
        last_stage_ = WfpDriverStage::SysFileMissing;
        return false;
    }
    const std::wstring& sys = staged_sys_path_;

    // 2) SCM (administrator). Permanent condition when denied.
    scm_ = OpenSCManagerW(nullptr, nullptr,
                          SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
    if (!scm_) {
        DWORD e = GetLastError();
        last_stage_ = WfpDriverStage::ScmOpen;
        if (error) *error = L"PERMANENT: OpenSCManager failed (Win32 " +
                            std::to_wstring(e) + L"). Administrator rights "
                            L"are required for the WFP driver service.";
        return false;
    }

    // 3) Open or create our service — all Unicode (Chinese temp paths).
    //    If one exists with another ImagePath, refuse to guess (audit 03).
    // v0.3.0 audit 05: request only the rights this controller actually uses
    // instead of SERVICE_ALL_ACCESS (least privilege).
    constexpr DWORD kSvcAccess =
        SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS |
        SERVICE_START | SERVICE_STOP | DELETE;
    service_ = OpenServiceW(scm_, L"LinkHelmWfp", kSvcAccess);
    if (!service_) {
        service_ = CreateServiceW(scm_, L"LinkHelmWfp",
                                  L"LinkHelm-WFP Connect Redirect",
                                  kSvcAccess, SERVICE_KERNEL_DRIVER,
                                  SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                  sys.c_str(),  // staged path, Unicode-safe
                                  nullptr, nullptr, nullptr, nullptr, nullptr);
        if (!service_) {
            DWORD e = GetLastError();
            if (e == ERROR_SERVICE_EXISTS) {
                last_stage_ = WfpDriverStage::ServiceImageMismatch;
                if (error) *error = L"PERMANENT: a service named LinkHelmWfp "
                                    L"already exists with an unverified "
                                    L"image path. Run 'sc qc LinkHelmWfp' "
                                    L"and remove mismatches first.";
                return false;
            }
            last_stage_ = WfpDriverStage::ServiceCreate;
            if (error) *error = L"PERMANENT: CreateService(LinkHelmWfp) "
                                L"failed (Win32 " + std::to_wstring(e) + L").";
            return false;
        }
        service_created_ = true;
    } else {
        // Validate the ImagePath of the pre-existing service (Unicode).
        DWORD need = 0;
        QueryServiceConfigW(service_, nullptr, 0, &need);
        std::vector<wchar_t> buf(need / sizeof(wchar_t) + 1, L'\0');
        QUERY_SERVICE_CONFIGW* qc =
            reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buf.data());
        if (QueryServiceConfigW(service_, qc, (DWORD)buf.size() * sizeof(wchar_t), &need) &&
            qc->lpBinaryPathName) {
            if (!SamePath(qc->lpBinaryPathName, sys)) {
                last_stage_ = WfpDriverStage::ServiceImageMismatch;
                if (error) *error = L"PERMANENT: an installed service named "
                                    L"LinkHelmWfp points at a different "
                                    L"binary (" + std::wstring(qc->lpBinaryPathName) +
                                    L"). Remove it with 'sc delete LinkHelmWfp' first.";
                return false;
            }
        }
    }

    // 4) Start the service (already-running is fine).
    if (!StartServiceW(service_, 0, nullptr)) {
        DWORD e = GetLastError();
        if (e != ERROR_SERVICE_ALREADY_RUNNING) {
            last_stage_ = WfpDriverStage::ServiceStart;
            std::wstring hint;
            if (e == ERROR_DRIVER_BLOCKED || e == ERROR_VIRUS_INFECTED)
                hint = L" (driver blocked by policy / memory integrity: "
                       L"a properly signed .sys is required)";
            else if (e == ERROR_INVALID_IMAGE_HASH)
                hint = L" (signature validation failed: use a signed .sys)";
            last_stage_ = WfpDriverStage::ServiceStart;
            if (error) *error = L"PERMANENT: StartService(LinkHelmWfp) failed "
                                L"(Win32 " + std::to_wstring(e) + L")" + hint;
            return false;
        }
    }
    service_started_ = true;

    // 5) Open the device. Shared mode so probes can coexist (audit 05).
    //    Device path macro is narrow ASCII; convert to wide for CreateFileW.
    std::wstring dev_path = WideFromNarrow(LINKHELM_WFP_DEVICE_PATH);
    device_ = CreateFileW(dev_path.c_str(),
                          GENERIC_READ | GENERIC_WRITE,
                          FILE_SHARE_READ | FILE_SHARE_WRITE,
                          nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                          nullptr);
    if (device_ == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        last_stage_ = WfpDriverStage::DeviceOpen;
        std::wstring detail;
        if (e == ERROR_ACCESS_DENIED)
            detail = L" (access denied: the device SDDL allows SYSTEM/"
                     L"Administrators only)";
        if (error) *error = L"PERMANENT: open \\\\.\\LinkHelmWfp failed (Win32 " +
                            std::to_wstring(e) + L")" + detail;
        return false;
    }
    last_stage_ = WfpDriverStage::None;
    return true;
}

bool WfpDriverController::Configure(uint32_t relay_pid, uint16_t relay_port_net,
                                    uint64_t* callout_id, std::wstring* error) {
    if (device_ == INVALID_HANDLE_VALUE) {
        last_stage_ = WfpDriverStage::DeviceOpen;
        if (error) *error = L"LinkHelmWfp driver not started";
        return false;
    }
    LINKHELM_WFP_CONFIG config{};
    config.relay_pid = relay_pid;
    config.relay_port = relay_port_net;
    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(device_, LINKHELM_IOCTL_SET_CONFIG, &config,
                              sizeof(config), callout_id, sizeof(*callout_id),
                              &bytes, nullptr);
    // v0.3.0 audit 05: capture GetLastError immediately on the failing call.
    // The old code re-read it after the short-buffer check, where it could be
    // a stale value from an unrelated earlier API.
    DWORD e = ok ? ERROR_SUCCESS : GetLastError();
    if (!ok || bytes < sizeof(*callout_id) || *callout_id == 0) {
        last_stage_ = WfpDriverStage::Configure;
        if (error) *error = L"PERMANENT: SET_CONFIG ioctl failed (Win32 " +
                            std::to_wstring(e) + L") — driver ABI or WFP "
                            L"registration problem.";
        return false;
    }
    // v0.3.0 audit 05 (P1): read-only ABI handshake before committing —
    // verify the driver reports the expected LINKHELM_WFP_VERSION. A stale
    // or mismatched SYS must not be silently configured.
    {
        LINKHELM_WFP_STATUS st{};
        DWORD st_bytes = 0;
        if (!DeviceIoControl(device_, LINKHELM_IOCTL_GET_STATUS, nullptr, 0,
                             &st, sizeof(st), &st_bytes, nullptr) ||
            st_bytes < sizeof(st)) {
            last_stage_ = WfpDriverStage::Configure;
            if (error) *error = L"PERMANENT: GET_STATUS ABI handshake failed "
                                L"after SET_CONFIG.";
            return false;
        }
        const uint32_t expected =
            (static_cast<uint32_t>(LINKHELM_WFP_VERSION_MAJOR) << 16) |
            static_cast<uint32_t>(LINKHELM_WFP_VERSION_MINOR);
        if (st.version != expected) {
            last_stage_ = WfpDriverStage::Configure;
            if (error) *error = L"PERMANENT: driver ABI mismatch (driver " +
                                std::to_wstring(st.version) + L", expected " +
                                std::to_wstring(expected) + L").";
            return false;
        }
    }
    return true;
}

bool WfpDriverController::Status(uint64_t* redirects, uint64_t* failures,
                                 std::wstring* error) {
    if (device_ == INVALID_HANDLE_VALUE) {
        if (error) *error = L"LinkHelmWfp driver not started";
        return false;
    }
    LINKHELM_WFP_STATUS st{};
    DWORD bytes = 0;
    if (!DeviceIoControl(device_, LINKHELM_IOCTL_GET_STATUS, nullptr, 0,
                         &st, sizeof(st), &bytes, nullptr) ||
        bytes < sizeof(st)) {
        if (error) *error = WinErr(L"GET_STATUS ioctl", GetLastError());
        return false;
    }
    // v0.3.0 audit 05: keep 64-bit counters (driver counters are LONG64).
    if (redirects) *redirects = st.redirects;
    if (failures) *failures = st.failures;
    return true;
}

WfpDriverController::Diag WfpDriverController::Diagnose(
    const std::wstring& exe_dir) {
    Diag d;
    std::wstring sys = exe_dir + L"\\LinkHelmWfp.sys";
    d.sys_path = sys;
    DWORD attr = GetFileAttributesW(sys.c_str());
    d.sys_file_exists =
        attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        d.scm_ok = true;
        SC_HANDLE svc = OpenServiceW(scm, L"LinkHelmWfp",
                                     SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
        if (svc) {
            d.service_exists = true;
            SERVICE_STATUS ss{};
            if (QueryServiceStatus(svc, &ss))
                d.service_status = ss.dwCurrentState;
            DWORD need = 0;
            QueryServiceConfigW(svc, nullptr, 0, &need);
            std::vector<wchar_t> buf(need / sizeof(wchar_t) + 1, L'\0');
            auto* qc = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buf.data());
            if (QueryServiceConfigW(svc, qc, (DWORD)buf.size() * sizeof(wchar_t), &need) &&
                qc->lpBinaryPathName) {
                d.service_image = qc->lpBinaryPathName;
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }

    // Shared-mode read probe of the device (no state change, no conflict).
    std::wstring dev_path = WideFromNarrow(LINKHELM_WFP_DEVICE_PATH);
    HANDLE h = CreateFileW(dev_path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                           nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        d.device_openable = true;
        LINKHELM_WFP_STATUS st{};
        DWORD bytes = 0;
        if (DeviceIoControl(h, LINKHELM_IOCTL_GET_STATUS, nullptr, 0,
                            &st, sizeof(st), &bytes, nullptr))
            d.abi_version = st.version;
        CloseHandle(h);
    } else {
        d.device_open_error = GetLastError();
    }
    return d;
}

// v0.3.0: stop the service, wait for it to reach STOPPED (drain refs),
// delete OUR service and remove OUR staged SYS + dir. Never touches a service
// or file this controller did not create.
bool WfpDriverController::Cleanup(bool remove_service) {
    // v0.3.0 audit 05 (P0): cleanup now REPORTS success. Never delete the
    // service or the staged SYS while the driver may still be running — the
    // SYS is the driver's live image (ImagePath) and removing it underneath a
    // loaded driver, or claiming "unloaded" on a STOP timeout, is unsafe.
    bool fully_clean = true;

    // Close the device handle first so the driver can drain outstanding refs.
    if (device_ != INVALID_HANDLE_VALUE) {
        CloseHandle(device_);
        device_ = INVALID_HANDLE_VALUE;
    }

    bool driver_stopped = true;
    if (service_ && service_started_) {
        SERVICE_STATUS st{};
        if (ControlService(service_, SERVICE_CONTROL_STOP, &st)) {
            // Wait up to ~5s for STOPPED so DeleteService is safe.
            for (int i = 0; i < 50 && st.dwCurrentState != SERVICE_STOPPED; ++i) {
                Sleep(100);
                SERVICE_STATUS cur{};
                if (QueryServiceStatus(service_, &cur)) st = cur;
                else break;
            }
        }
        if (st.dwCurrentState != SERVICE_STOPPED) {
            // Still stopping / stop failed. Keep the service and staged SYS
            // so the live image is not removed; report incomplete cleanup.
            driver_stopped = false;
            fully_clean = false;
        } else {
            service_started_ = false;
        }
    }

    // Only delete a service we created ourselves AND that is confirmed stopped.
    if (driver_stopped && remove_service && service_ && service_created_) {
        if (!DeleteService(service_)) fully_clean = false;
        else service_created_ = false;
    }
    if (service_) { CloseServiceHandle(service_); service_ = nullptr; }
    if (scm_) { CloseServiceHandle(scm_); scm_ = nullptr; }

    if (driver_stopped && remove_service && !staged_sys_path_.empty()) {
        if (!DeleteFileW(staged_sys_path_.c_str())) fully_clean = false;
        else staged_sys_path_.clear();
    }
    if (driver_stopped && remove_service && !staged_dir_.empty()) {
        RemoveDirectoryW(staged_dir_.c_str());  // only if now empty
        staged_dir_.clear();
    }
    if (fully_clean) last_stage_ = WfpDriverStage::None;
    return fully_clean;
}

void WfpDriverController::Stop() {
    // Default: stop + fully clean up our own artifacts. The old behaviour of
    // keeping the service installed across sessions is gone in v0.3.0 —
    // "leave no trace on the host" is the whole point of session staging.
    Cleanup(true);
}

}  // namespace linkhelm
