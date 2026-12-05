// LinkHelm-WFP — kernel driver service management + device I/O helper (MIT).
//
// beta0.1.0: stage-classified errors, shared-mode device open, existing
// service ImagePath validation. See wfp_driver.h for the audit mapping.
#include "wfp_driver.h"

#include "../shared/linkhelm_wfp.h"

#include <string>
#include <vector>

namespace linkhelm {
namespace {

std::wstring WinErr(const wchar_t* what, DWORD e) {
    return std::wstring(what) + L" failed (Win32 error " + std::to_wstring(e) + L")";
}

}  // namespace

WfpDriverController::~WfpDriverController() { Stop(); }

bool WfpDriverController::Start(const std::wstring& exe_dir, std::wstring* error) {
    last_stage_ = WfpDriverStage::None;

    // 1) The driver file must exist next to the exe. Permanent condition.
    std::wstring sys = exe_dir + L"\\LinkHelmWfp.sys";
    DWORD attr = GetFileAttributesW(sys.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) {
        last_stage_ = WfpDriverStage::SysFileMissing;
        if (error) *error = L"PERMANENT: LinkHelmWfp.sys not found at \"" +
                            sys + L"\". Build it with VS+WDK (see "
                            L"driver/linkhelmwfp/README.md) and place it "
                            L"next to the exe.";
        return false;
    }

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

    // 3) Open or create our service. If one exists with another ImagePath,
    //    refuse to guess (audit 03: cannot assume which binary would load).
    service_ = OpenServiceA(scm_, LINKHELM_WFP_DRIVER_SERVICE_NAME,
                            SERVICE_ALL_ACCESS);
    if (!service_) {
        service_ = CreateServiceA(scm_, LINKHELM_WFP_DRIVER_SERVICE_NAME,
                                  "LinkHelm-WFP Connect Redirect",
                                  SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
                                  SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                  std::string(sys.begin(), sys.end()).c_str(),
                                  nullptr, nullptr, nullptr, nullptr, nullptr);
        if (!service_) {
            DWORD e = GetLastError();
            if (e == ERROR_SERVICE_EXISTS) {
                // Rare race: another process installed it between Open and
                // Create. Refuse to guess which binary would load.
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
        // Validate the ImagePath of the pre-existing service.
        DWORD need = 0;
        QueryServiceConfigA(service_, nullptr, 0, &need);
        std::vector<char> buf(need);
        QUERY_SERVICE_CONFIGA* qc =
            reinterpret_cast<QUERY_SERVICE_CONFIGA*>(buf.data());
        if (QueryServiceConfigA(service_, qc, (DWORD)buf.size(), &need) &&
            qc->lpBinaryPathName) {
            std::string img = qc->lpBinaryPathName;
            // Compare case-insensitively against our exe dir.
            std::string want(sys.begin(), sys.end());
            auto norm = [](std::string s) {
                for (auto& c : s) c = (char)tolower((unsigned char)c);
                if (s.size() > 1 && s[1] == ':') s.insert(0, "\\\\?\\");
                return s;
            };
            if (norm(img) != norm(want)) {
                last_stage_ = WfpDriverStage::ServiceImageMismatch;
                std::wstring wimg(img.begin(), img.end());
                if (error) *error = L"PERMANENT: an installed service named "
                                    L"LinkHelmWfp points at a different "
                                    L"binary (" + wimg + L"). Remove it with "
                                    L"'sc delete LinkHelmWfp' first.";
                return false;
            }
        }
    }

    // 4) Start the service (already-running is fine).
    if (!StartServiceA(service_, 0, nullptr)) {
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
    device_ = CreateFileA(LINKHELM_WFP_DEVICE_PATH,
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
    if (!DeviceIoControl(device_, LINKHELM_IOCTL_SET_CONFIG, &config, sizeof(config),
                         callout_id, sizeof(*callout_id), &bytes, nullptr) ||
        bytes < sizeof(*callout_id) || *callout_id == 0) {
        DWORD e = GetLastError();
        last_stage_ = WfpDriverStage::Configure;
        if (error) *error = L"PERMANENT: SET_CONFIG ioctl failed (Win32 " +
                            std::to_wstring(e) + L") — driver ABI or WFP "
                            L"registration problem.";
        return false;
    }
    return true;
}

bool WfpDriverController::Status(uint32_t* redirects, uint32_t* failures,
                                 std::wstring* error) {
    if (device_ == INVALID_HANDLE_VALUE) {
        if (error) *error = L"LinkHelmWfp driver not started";
        return false;
    }
    LINKHELM_WFP_STATUS st{};
    DWORD bytes = 0;
    if (!DeviceIoControl(device_, LINKHELM_IOCTL_GET_STATUS, nullptr, 0,
                         &st, sizeof(st), &bytes, nullptr)) {
        if (error) *error = WinErr(L"GET_STATUS ioctl", GetLastError());
        return false;
    }
    if (redirects) *redirects = static_cast<uint32_t>(st.redirects);
    if (failures) *failures = static_cast<uint32_t>(st.failures);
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
        SC_HANDLE svc = OpenServiceA(scm, LINKHELM_WFP_DRIVER_SERVICE_NAME,
                                     SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
        if (svc) {
            d.service_exists = true;
            SERVICE_STATUS ss{};
            if (QueryServiceStatus(svc, &ss))
                d.service_status = ss.dwCurrentState;
            DWORD need = 0;
            QueryServiceConfigA(svc, nullptr, 0, &need);
            std::vector<char> buf(need);
            auto* qc = reinterpret_cast<QUERY_SERVICE_CONFIGA*>(buf.data());
            if (QueryServiceConfigA(svc, qc, (DWORD)buf.size(), &need) &&
                qc->lpBinaryPathName) {
                std::string img = qc->lpBinaryPathName;
                d.service_image.assign(img.begin(), img.end());
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }

    // Shared-mode read probe of the device (no state change, no conflict).
    HANDLE h = CreateFileA(LINKHELM_WFP_DEVICE_PATH, GENERIC_READ,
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

void WfpDriverController::Stop() {
    if (device_ != INVALID_HANDLE_VALUE) {
        CloseHandle(device_);
        device_ = INVALID_HANDLE_VALUE;
    }
    if (service_ && service_started_) {
        SERVICE_STATUS st{};
        ControlService(service_, SERVICE_CONTROL_STOP, &st);
    }
    if (service_) { CloseServiceHandle(service_); service_ = nullptr; }
    if (scm_) { CloseServiceHandle(scm_); scm_ = nullptr; }
    // A demand-start driver package is kept installed for the next session;
    // only a service created here is recorded (never deletes other services).
    service_created_ = false;
    service_started_ = false;
    last_stage_ = WfpDriverStage::None;
}

}  // namespace linkhelm
