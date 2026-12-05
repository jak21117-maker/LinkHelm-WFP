// LinkHelm-WFP — user-mode WFP object manager (MIT).
// Public Microsoft WFP API only; no GPL code is imported from simplewall.
#include "wfp_backend.h"

#include "../shared/linkhelm_wfp.h"

// fwpmu.h is available in both the Windows SDK and MinGW-w64. Fwpm* user-mode
// functions live in fwpuclnt.dll (MinGW import lib: libfwpuclnt.a).
#include <fwpmu.h>

#include <string>

#ifndef LINKHELM_FWPM_SESSION_FLAG_DYNAMIC
#define LINKHELM_FWPM_SESSION_FLAG_DYNAMIC 0x00000001u
#endif

namespace linkhelm {
namespace {

std::wstring Err(DWORD code, const wchar_t* what) {
    return std::wstring(what) + L" failed (WFP error " +
           std::to_wstring(code) + L")";
}

GUID ProviderKey() { GUID g = LINKHELM_WFP_PROVIDER_KEY; return g; }
GUID SubLayerKey() { GUID g = LINKHELM_WFP_SUBLAYER_KEY; return g; }
GUID CalloutKey()  { GUID g = LINKHELM_WFP_CALLOUT_KEY; return g; }
GUID FilterKey()   { GUID g = LINKHELM_WFP_FILTER_KEY; return g; }
GUID RedirectLayer() { GUID g = LINKHELM_FWPM_LAYER_CONNECT_REDIRECT_V4; return g; }

}  // namespace

WfpBackend::~WfpBackend() { Uninstall(); }

void WfpBackend::CleanupObjects() {
    // Dependency order: filter -> callout -> sublayer -> provider.
    if (engine_ && filter_added_)
        FwpmFilterDeleteById0(engine_, filter_id_);
    if (engine_ && callout_added_) {
        GUID key = CalloutKey();
        FwpmCalloutDeleteByKey0(engine_, &key);
    }
    if (engine_ && sublayer_added_) {
        GUID key = SubLayerKey();
        FwpmSubLayerDeleteByKey0(engine_, &key);
    }
    if (engine_ && provider_added_) {
        GUID key = ProviderKey();
        FwpmProviderDeleteByKey0(engine_, &key);
    }
    filter_added_ = callout_added_ = sublayer_added_ = provider_added_ = false;
    filter_id_ = callout_id_ = 0;
}

bool WfpBackend::Install(uint64_t callout_id, std::wstring* error) {
    if (engine_) return true;
    callout_id_ = callout_id;

    FWPM_SESSION0 session{};
    session.flags = LINKHELM_FWPM_SESSION_FLAG_DYNAMIC;
    session.txnWaitTimeoutInMSec = 5000;
    session.displayData.name = const_cast<wchar_t*>(L"LinkHelm-WFP relay session");
    session.displayData.description =
        const_cast<wchar_t*>(L"Short-lived, dynamically cleaned connection redirect");

    DWORD rc = FwpmEngineOpen0(nullptr, 10 /* RPC_C_AUTHN_WINNT */, nullptr,
                               &session, &engine_);
    if (rc != ERROR_SUCCESS || !engine_) {
        if (error) *error = Err(rc, L"FwpmEngineOpen0 (administrator/BFE required)");
        if (engine_) { FwpmEngineClose0(engine_); engine_ = nullptr; }
        return false;
    }

    bool committed = false;
    rc = FwpmTransactionBegin0(engine_, 0);
    if (rc != ERROR_SUCCESS) {
        if (error) *error = Err(rc, L"FwpmTransactionBegin0");
        goto fail;
    }

    {
        GUID key = ProviderKey();
        FWPM_PROVIDER0 provider{};
        provider.providerKey = key;
        provider.displayData.name = const_cast<wchar_t*>(L"LinkHelm-WFP");
        provider.displayData.description =
            const_cast<wchar_t*>(L"LinkHelm-WFP connection redirect provider");
        rc = FwpmProviderAdd0(engine_, &provider, nullptr);
        if (rc != ERROR_SUCCESS) {
            if (error) *error = Err(rc, L"FwpmProviderAdd0");
            goto fail;
        }
        provider_added_ = true;
    }
    {
        GUID key = SubLayerKey();
        GUID provider = ProviderKey();
        FWPM_SUBLAYER0 sub{};
        sub.subLayerKey = key;
        sub.displayData.name = const_cast<wchar_t*>(L"LinkHelm-WFP sublayer");
        sub.displayData.description =
            const_cast<wchar_t*>(L"Authorized application connections only");
        sub.providerKey = &provider;
        // Moderate weight: cooperate with other callouts instead of claiming
        // the highest priority or blocking traffic from other products.
        sub.weight = 0x4000;
        rc = FwpmSubLayerAdd0(engine_, &sub, nullptr);
        if (rc != ERROR_SUCCESS) {
            if (error) *error = Err(rc, L"FwpmSubLayerAdd0");
            goto fail;
        }
        sublayer_added_ = true;
    }
    {
        GUID key = CalloutKey();
        GUID provider = ProviderKey();
        FWPM_CALLOUT0 callout{};
        callout.calloutKey = key;
        callout.displayData.name = const_cast<wchar_t*>(L"LinkHelm-WFP connect redirect");
        callout.displayData.description =
            const_cast<wchar_t*>(L"Redirects authorized TCP connects to the local relay");
        callout.providerKey = &provider;
        callout.applicableLayer = RedirectLayer();
        callout.calloutId = static_cast<UINT32>(callout_id);
        rc = FwpmCalloutAdd0(engine_, &callout, nullptr, nullptr);
        if (rc != ERROR_SUCCESS) {
            if (error) *error = Err(rc, L"FwpmCalloutAdd0 (is the driver running?)");
            goto fail;
        }
        callout_added_ = true;
    }
    {
        GUID key = FilterKey();
        GUID provider = ProviderKey();
        GUID sublayer = SubLayerKey();
        GUID callout = CalloutKey();
        FWPM_FILTER0 filter{};
        filter.filterKey = key;
        filter.displayData.name = const_cast<wchar_t*>(L"LinkHelm-WFP TCP redirect");
        filter.displayData.description =
            const_cast<wchar_t*>(L"Redirect TCP connect to 127.0.0.1 relay");
        filter.providerKey = &provider;
        filter.layerKey = RedirectLayer();
        filter.subLayerKey = sublayer;
        filter.numFilterConditions = 0;  // the driver applies the fine policy
        filter.action.type = FWP_ACTION_CALLOUT_TERMINATING;
        filter.action.calloutKey = callout;
        rc = FwpmFilterAdd0(engine_, &filter, nullptr, &filter_id_);
        if (rc != ERROR_SUCCESS) {
            if (error) *error = Err(rc, L"FwpmFilterAdd0");
            goto fail;
        }
        filter_added_ = true;
    }

    rc = FwpmTransactionCommit0(engine_);
    if (rc != ERROR_SUCCESS) {
        if (error) *error = Err(rc, L"FwpmTransactionCommit0");
        goto fail;
    }
    committed = true;
    return true;

fail:
    if (!committed) FwpmTransactionAbort0(engine_);
    CleanupObjects();
    if (engine_) { FwpmEngineClose0(engine_); engine_ = nullptr; }
    return false;
}

void WfpBackend::Uninstall() {
    if (!engine_) return;
    DWORD rc = FwpmTransactionBegin0(engine_, 0);
    bool in_txn = rc == ERROR_SUCCESS;
    CleanupObjects();
    if (in_txn) {
        if (FwpmTransactionCommit0(engine_) != ERROR_SUCCESS)
            FwpmTransactionAbort0(engine_);
    }
    FwpmEngineClose0(engine_);
    engine_ = nullptr;
}

}  // namespace linkhelm
