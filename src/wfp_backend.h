// LinkHelm-WFP — user-mode WFP object manager.
//
// Design notes (see docs/WFP_MIGRATION.md):
//   * The object-management pattern (engine session -> provider -> sublayer
//     -> callout -> filter, short transactions, cleanup in reverse order)
//     follows the public Microsoft WFP API and the audit recommendations in
//     LinkHelm_WFP_v0.5.12_migration_review.docx. simplewall (GPLv3) was used
//     only as a read-only reference for pattern selection; no simplewall
//     source is copied or linked.
//   * A DYNAMIC session is used: Windows deletes our WFP objects when the
//     engine handle closes, so a crash can never leave a global firewall
//     rule behind. Only objects created by this class are removed.
//   * This class does not touch system DNS, routes, proxy settings or any
//     firewall object owned by another product.
#pragma once

#include <windows.h>

#include <cstdint>
#include <string>

namespace linkhelm {

class WfpBackend {
public:
    WfpBackend() = default;
    ~WfpBackend();

    WfpBackend(const WfpBackend&) = delete;
    WfpBackend& operator=(const WfpBackend&) = delete;

    // Open a dynamic BFE session and create provider/sublayer/callout/filter.
    // The kernel callout must already be registered (see WfpDriverController).
    bool Install(uint64_t callout_id, std::wstring* error);

    // Remove only the objects created by Install(), then close the session.
    // Cleanup errors are reported through *error (engine logs them).
    void Uninstall(std::wstring* error = nullptr);

    bool installed() const { return engine_ != nullptr; }
    uint64_t filter_id() const { return filter_id_; }

private:
    void CleanupObjects(std::wstring* error = nullptr);

    HANDLE engine_ = nullptr;
    bool provider_added_ = false;
    bool sublayer_added_ = false;
    bool callout_added_ = false;
    bool filter_added_ = false;
    uint64_t callout_id_ = 0;
    uint64_t filter_id_ = 0;
};

}  // namespace linkhelm
