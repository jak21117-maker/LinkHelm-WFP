// LinkHelm-WFP — kernel driver service + device I/O helper (MIT).
#include "wfp_driver.h"

#include "../shared/linkhelm_wfp.h"

#include <string>

namespace linkhelm {
namespace {

std::wstring WinErr(const wchar_t* what, DWORD e) {
    return std::wstring(what) + L" failed (Win32 error " + std::to_wstring(e) + L")";
}

}  // namespace

WfpDriverController::~WfpDriverController() { Stop(); }

bool WfpDriverController::Start(const std::wstring& exe_dir, std::wstring* error) {
    scm_ = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm_) {
        if (error) *error = WinErr(L"OpenSCManager (administrator required)", GetLastError());
        return false;
    }
    service_ = OpenServiceA(scm_, LINKHELM_WFP_DRIVER_SERVICE_NAME, SERVICE_ALL_ACCESS);
    if (!service_) {
        std::wstring sys = exe_dir + L"\\LinkHelmWfp.sys";
        service_ = CreateServiceA(scm_, LINKHELM_WFP_DRIVER_SERVICE_NAME,
                                  "LinkHelm-WFP Connect Redirect",
                                  SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
                                  SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                  std::string(sys.begin(), sys.end()).c_str(),
                                  nullptr, nullptr, nullptr, nullptr, nullptr);
        if (!service_) {
            if (error) *error = WinErr(L"CreateService(LinkHelmWfp)", GetLastError());
            return false;
        }
        service_created_ = true;
    }
    if (!StartServiceA(service_, 0, nullptr)) {
        DWORD e = GetLastError();
        if (e != ERROR_SERVICE_ALREADY_RUNNING) {
            if (error) *error = WinErr(L"StartService(LinkHelmWfp)", e);
            return false;
        }
    }
    service_started_ = true;

    device_ = CreateFileA(LINKHELM_WFP_DEVICE_PATH, GENERIC_READ | GENERIC_WRITE,
                          0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (device_ == INVALID_HANDLE_VALUE) {
        if (error) *error = WinErr(L"open \\\\.\\LinkHelmWfp", GetLastError());
        return false;
    }
    return true;
}

bool WfpDriverController::Configure(uint32_t relay_pid, uint16_t relay_port_net,
                                    uint64_t* callout_id, std::wstring* error) {
    if (device_ == INVALID_HANDLE_VALUE) {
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
        if (error) *error = WinErr(L"IOCTL_LINKHELM_SET_CONFIG", GetLastError());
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
        if (error) *error = WinErr(L"IOCTL_LINKHELM_GET_STATUS", GetLastError());
        return false;
    }
    if (redirects) *redirects = static_cast<uint32_t>(st.redirects);
    if (failures) *failures = static_cast<uint32_t>(st.failures);
    return true;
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
    // only a service created by a failed install is removed.
    if (service_created_) service_created_ = false;
    service_started_ = false;
}

}  // namespace linkhelm
