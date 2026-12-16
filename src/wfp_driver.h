// LinkHelm-WFP — kernel driver service management + device I/O helper (MIT).
//
// beta0.1.0 rework (audit 03/05/09):
//   * SCM service management and device access are separate concerns with
//     separately classified errors. A failure now reports WHICH stage broke:
//     missing driver file, service missing, service start failed, signature
//     blocked, device open refused, or ABI mismatch.
//   * The device is opened with FILE_SHARE_READ | FILE_SHARE_WRITE so the
//     read-only probe can coexist instead of reporting a misleading
//     "NOT RUNNING" on a sharing violation (audit 05).
//   * Existing-service ImagePath is validated: if a same-named service
//     already points at a different binary, that is reported instead of
//     silently loading unknown code (audit 03).
//   * Permanent conditions (missing file / missing service / access denied)
//     are reported as PERMANENT so the UI does not waste 10 retries.
#pragma once

#include <windows.h>

#include <cstdint>
#include <string>

namespace linkhelm {

// Fine-grained stage of the last failed Start(), for logs and UI decisions.
enum class WfpDriverStage {
    None,
    ScmOpen,          // OpenSCManager failed (usually: not administrator)
    SysFileMissing,   // LinkHelmWfp.sys not found next to the exe
    ServiceMissing,   // no installed service and CreateService not attempted
    ServiceCreate,    // CreateService failed
    ServiceImageMismatch,  // existing service points at another binary
    ServiceStart,     // StartService failed (signature blocked, etc.)
    DeviceOpen,       // CreateFile on \\.LinkHelmWfp failed
    Configure,        // SET_CONFIG ioctl failed
    AlreadyRunning    // engine state, not driver state
};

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

    // v0.3.0: 64-bit counters — driver counters are volatile LONG64.
    bool Status(uint64_t* redirects, uint64_t* failures, std::wstring* error);

    // v0.3.0: remove the demand-start driver service and its temporary
    // SYS copy created by this controller. Called by Stop() by default;
    // exposed so the tray "quit & clean up" path can force it. Never touches
    // a service or file this controller did not create.
    // v0.3.0: returns true only when the driver is confirmed stopped and all
    // owned service/SYS artifacts were removed. False means artifacts were
    // deliberately retained (e.g. STOP timeout) — never claim "unloaded".
    bool Cleanup(bool remove_service);

    // Read-only health report for diagnostics (no state change). Safe to
    // call at any time; does not require a successful Start().
    struct Diag {
        bool scm_ok = false;
        bool sys_file_exists = false;
        std::wstring sys_path;
        bool service_exists = false;
        std::wstring service_image;   // ImagePath of the installed service
        uint32_t service_status = 0;  // SERVICE_* state, 0 if none
        bool device_openable = false;
        uint32_t device_open_error = 0;
        uint32_t abi_version = 0;     // driver-reported version, 0 if n/a
    };
    Diag Diagnose(const std::wstring& exe_dir);

    // Close device, stop the service. Never deletes other products' services.
    void Stop();

    bool started() const { return device_ != INVALID_HANDLE_VALUE; }
    WfpDriverStage last_stage() const { return last_stage_; }

private:
    SC_HANDLE scm_ = nullptr;
    SC_HANDLE service_ = nullptr;
    HANDLE device_ = INVALID_HANDLE_VALUE;
    bool service_started_ = false;
    bool service_created_ = false;
    // v0.3.0: the SYS is staged into a per-session temp dir under the
    // app directory (never System32). Tracked so Stop/Cleanup can remove it.
    std::wstring staged_sys_path_;
    std::wstring staged_dir_;
    WfpDriverStage last_stage_ = WfpDriverStage::None;
};

}  // namespace linkhelm
