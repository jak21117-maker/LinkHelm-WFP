// LinkHelm-WFP — kernel driver service + device I/O helper.
#pragma once

#include <windows.h>

#include <cstdint>
#include <string>

namespace linkhelm {

class WfpDriverController {
public:
    WfpDriverController() = default;
    ~WfpDriverController();
    WfpDriverController(const WfpDriverController&) = delete;
    WfpDriverController& operator=(const WfpDriverController&) = delete;

    // Install (if needed) and start LinkHelmWfp.sys from the given directory.
    bool Start(const std::wstring& exe_dir, std::wstring* error);

    // Register the relay process and port with the callout; the driver
    // registers its WFP callout and returns the kernel callout id.
    bool Configure(uint32_t relay_pid, uint16_t relay_port_net,
                   uint64_t* callout_id, std::wstring* error);

    bool Status(uint32_t* redirects, uint32_t* failures, std::wstring* error);

    // Close device, stop the service. Never deletes other products' services.
    void Stop();

    bool started() const { return device_ != INVALID_HANDLE_VALUE; }

private:
    SC_HANDLE scm_ = nullptr;
    SC_HANDLE service_ = nullptr;
    HANDLE device_ = INVALID_HANDLE_VALUE;
    bool service_started_ = false;
    bool service_created_ = false;
};

}  // namespace linkhelm
