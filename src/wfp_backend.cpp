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

// MinGW's fwpmu.h does not declare the TCP protocol condition GUID; the
// value matches the Windows SDK (fwpmu.h) and is cross-checked against
// public WireGuard-Go bindings.
#ifndef FWPM_CONDITION_IP_PROTOCOL
static const GUID kLinkHelmIpProtocolCondition = {
    0x3971ef2b, 0x623e, 0x4f9a,
    { 0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7 } };
#define FWPM_CONDITION_IP_PROTOCOL kLinkHelmIpProtocolCondition
#endif
#ifndef FWP_TCP
#define FWP_TCP 6  // IPPROTO_TCP (fwptypes.h enum value)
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

void WfpBackend::CleanupObjects(std::wstring* error) {
    // Dependency order: filter -> callout -> sublayer -> provider. Every
    // return value is checked: a failed delete is reported, never swallowed
    // (audit 05/09: a leftover terminating filter could be treated as a
    // system-wide block).
    bool ok = true;
    // v0.3.0 audit 06: clear each flag ONLY when that object was actually
    // deleted. A failed delete keeps its flag so a later Uninstall can retry.
    if (engine_ && filter_added_) {
        DWORD rc = FwpmFilterDeleteById0(engine_, filter_id_);
        if (rc == ERROR_SUCCESS) { filter_added_ = false; filter_id_ = 0; }
        else { ok = false; if (error) *error = Err(rc, L"FwpmFilterDeleteById0 (cleanup)"); }
    }
    if (engine_ && callout_added_) {
        GUID key = CalloutKey();
        DWORD rc = FwpmCalloutDeleteByKey0(engine_, &key);
        if (rc == ERROR_SUCCESS) { callout_added_ = false; callout_id_ = 0; }
        else { ok = false; if (error) *error = Err(rc, L"FwpmCalloutDeleteByKey0 (cleanup)"); }
    }
    if (engine_ && sublayer_added_) {
        GUID key = SubLayerKey();
        DWORD rc = FwpmSubLayerDeleteByKey0(engine_, &key);
        if (rc == ERROR_SUCCESS) sublayer_added_ = false;
        else { ok = false; if (error) *error = Err(rc, L"FwpmSubLayerDeleteByKey0 (cleanup)"); }
    }
    if (engine_ && provider_added_) {
        GUID key = ProviderKey();
        DWORD rc = FwpmProviderDeleteByKey0(engine_, &key);
        if (rc == ERROR_SUCCESS) provider_added_ = false;
        else { ok = false; if (error) *error = Err(rc, L"FwpmProviderDeleteByKey0 (cleanup)"); }
    }
    if (ok && error) error->clear();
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
        // Audit 05/09 fix: never install a global unconditional rule. The
        // filter is scoped to TCP at the BFE layer; the driver additionally
        // skips our own relay process, loopback targets and already-redirected
        // connections.
        FWPM_FILTER_CONDITION0 cond[1]{};
        cond[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
        cond[0].matchType = FWP_MATCH_EQUAL;
        cond[0].conditionValue.type = FWP_UINT8;
        cond[0].conditionValue.uint8 = FWP_TCP;  // 6
        filter.numFilterConditions = 1;
        filter.filterCondition = cond;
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

void WfpBackend::Uninstall(std::wstring* error) {
    if (!engine_) return;
    DWORD rc = FwpmTransactionBegin0(engine_, 0);
    bool in_txn = rc == ERROR_SUCCESS;
    CleanupObjects(error);
    if (in_txn) {
        if (FwpmTransactionCommit0(engine_) != ERROR_SUCCESS) {
            if (error) *error = L"WFP uninstall transaction commit failed";
            FwpmTransactionAbort0(engine_);
        }
    }
    FwpmEngineClose0(engine_);
    engine_ = nullptr;
}

}  // namespace linkhelm
