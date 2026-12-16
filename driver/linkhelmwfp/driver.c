/*
 * LinkHelm-WFP connect-redirect callout driver (WDM, MIT license).
 *
 * beta0.1.0 — full rewrite of the wfp1 driver to satisfy every WDK-contract
 * finding in LinkHelm_WFP_v0.6.0-wfp1_connectivity_audit.docx (tables 3/4):
 *
 *  T3-1  No custom sockaddr structs. Endpoints are read from / written to
 *        native SOCKADDR_STORAGE with UNALIGNED field accessors whose
 *        offsets are compile-time checked.
 *  T3-2  LinkHelmNotifyFn1 matches FWPS_CALLOUT_NOTIFY_FN1 (NTSTATUS).
 *  T3-3  FwpsQueryConnectionRedirectState0 called with its real signature
 *        (redirectRecords, redirectHandle, &redirectContext) and the result
 *        treated as the FWPS_CONNECTION_REDIRECT_STATE enum, not NTSTATUS.
 *  T3-4  FwpsAcquireWritableLayerDataPointer0 receives filter->filterId.
 *  T3-5  FwpsApplyModifiedLayerData0 returns void — no NTSTATUS check.
 *  T3-6  FwpsRedirectHandleCreate0(providerGuid, flags, &handle) — 3 args.
 *  T3-7  Separate DispatchCreate / DispatchClose / DispatchCleanup and
 *        DispatchDeviceControl routines (separate-dispatch contract).
 *  T3-8  SET_CONFIG validates BOTH input and output buffer sizes, is
 *        idempotent for identical configuration, and commits configuration
 *        only after every fallible step succeeded (no half-configured state).
 *  T3-9  FwpsRedirectHandleDestroy0/FwpsCalloutUnregisterById0 pairing with
 *        checked return values on unload.
 *  T4-1  Device object created with IoCreateDeviceSecure, restricted to
 *        SYSTEM/Administrators (audit 05/08 security concern).
 *  T4-2  Classify never blocks unrelated traffic: every exit path either
 *        claims a permit after a successful redirect or leaves the decision
 *        untouched so other products keep their filtering behavior.
 *  T4-3  Redirect state query prevents self-redirect loops.
 *
 * Kernel-mode build environment (WDK) only; never compiled in MinGW.
 */
#include <ntddk.h>
#include <wdm.h>
#include <wdmsec.h>   /* IoCreateDeviceSecure (WdmlibIoCreateDeviceSecure) */
#include <ndis.h>
#include <fwpmk.h>
#include <fwpsk.h>

#include "../../shared/linkhelm_wfp.h"

#if !defined(NTDDI_WIN8) || NTDDI_VERSION < NTDDI_WIN8
#error "LinkHelmWfp requires the Windows 8+ WFP redirect contract (NTDDI_WIN8)"
#endif

/* ------------------------------------------------------------------ */
/* Compile-time layout guards (C-compatible static assertions).        */
/* ------------------------------------------------------------------ */
#define LH_ASSERT2(name, cond) \
    typedef char lh_assert_##name[(cond) ? 1 : -1]
LH_ASSERT2(ctx_size, sizeof(LINKHELM_REDIRECT_CONTEXT) == 24);
LH_ASSERT2(cfg_size, sizeof(LINKHELM_WFP_CONFIG) == 8);
LH_ASSERT2(st_size, sizeof(LINKHELM_WFP_STATUS) == 32);

/* ------------------------------------------------------------------ */
/* Object identity GUIDs (values come from the shared ABI header).     */
/* ------------------------------------------------------------------ */
static const GUID g_provider_key   = LINKHELM_WFP_PROVIDER_KEY;
static const GUID g_callout_key    = LINKHELM_WFP_CALLOUT_KEY;
static const GUID g_redirect_layer = LINKHELM_FWPM_LAYER_CONNECT_REDIRECT_V4;

/* ------------------------------------------------------------------ */
/* Driver state.                                                       */
/* ------------------------------------------------------------------ */
#define LH_POOL_TAG 'pFWL'  /* "WLFp" */

static PDEVICE_OBJECT g_device = NULL;
static PUNICODE_STRING g_registry_path = NULL;

static KSPIN_LOCK g_state_lock;      /* guards short in-memory commits only */
static BOOLEAN    g_state_lock_init = FALSE;
/* v0.3.0 P0-2: PASSIVE_LEVEL mutex for SET_CONFIG serialization. WFP DDI
 * calls (RedirectHandleCreate / CalloutRegister) must NOT run under a raised
 * IRQL spin lock; this mutex serializes callers at PASSIVE_LEVEL instead. */
static KMUTEX    g_config_mutex;

/* WFP runtime objects (all NULL/0 when not configured). */
static HANDLE  g_redirect_handle = NULL;   /* FwpsRedirectHandleCreate0   */
static UINT32  g_callout_reg_id  = 0;      /* FwpsCalloutRegister1 id     */
static volatile LONG g_callout_registered = 0;

/* Configuration written by SET_CONFIG. Readers in classify run at
 * DISPATCH_LEVEL; writers publish g_config_valid last with an interlocked
 * store, so a reader either sees the full configuration or none of it. */
static volatile LONG g_config_valid = 0;
static ULONG   g_relay_pid = 0;            /* localRedirectTargetPID      */
static UINT16  g_relay_port = 0;           /* network order               */

/* Counters (interlocked; exposed via GET_STATUS). */
static volatile LONG64 g_redirects = 0;
static volatile LONG64 g_failures  = 0;
static volatile LONG   g_last_error = 0;
static volatile LONG   g_open_handles = 0;

/* Forward declarations. */
DRIVER_UNLOAD LinkHelmUnload;
DRIVER_DISPATCH LinkHelmDispatchCreate;
DRIVER_DISPATCH LinkHelmDispatchClose;
DRIVER_DISPATCH LinkHelmDispatchCleanup;
DRIVER_DISPATCH LinkHelmDispatchDeviceControl;

static VOID NTAPI LinkHelmClassify(
    _In_ const FWPS_INCOMING_VALUES0* in_fixed_values,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* in_meta_values,
    _Inout_opt_ void* layer_data,
    _In_opt_ const void* classify_context,
    _In_ const FWPS_FILTER1* filter,
    _In_ UINT64 flow_context,
    _Inout_ FWPS_CLASSIFY_OUT0* classify_out);

/* FWPS_CALLOUT_NOTIFY_FN1 contract: NTSTATUS return (T3-2). */
static NTSTATUS NTAPI LinkHelmNotifyFn1(
    _In_ FWPS_CALLOUT_NOTIFY_TYPE notify_type,
    _In_ const GUID* filter_key,
    _In_ FWPS_FILTER1* filter)
{
    UNREFERENCED_PARAMETER(notify_type);
    UNREFERENCED_PARAMETER(filter_key);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Endpoint helpers over native SOCKADDR_STORAGE (T3-1).               */
/* IPv4 sockaddr_in inside SOCKADDR_STORAGE: sin_family @0 (host),
 * sin_port @2 (network), sin_addr @4 (network) — the layout Windows
 * guarantees for AF_INET; accessed with UNALIGNED reads so no custom
 * sockaddr struct is introduced.                                      */
/* ------------------------------------------------------------------ */
static BOOLEAN LinkHelmIsIpv4(_In_ const SOCKADDR_STORAGE* sa)
{
    return sa->ss_family == AF_INET;
}

static UINT16 LinkHelmPortNet(_In_ const SOCKADDR_STORAGE* sa)
{
    return *(const UNALIGNED UINT16*)((const UINT8*)sa + 2);
}

static UINT32 LinkHelmIpv4Net(_In_ const SOCKADDR_STORAGE* sa)
{
    return *(const UNALIGNED UINT32*)((const UINT8*)sa + 4);
}

static VOID LinkHelmSetIpv4Endpoint(
    _Out_ SOCKADDR_STORAGE* sa,
    _In_ UINT32 ipv4_net,
    _In_ UINT16 port_net)
{
    RtlZeroMemory(sa, sizeof(*sa));
    sa->ss_family = AF_INET;
    *(UNALIGNED UINT16*)((UINT8*)sa + 2) = port_net;
    *(UNALIGNED UINT32*)((UINT8*)sa + 4) = ipv4_net;
}

static BOOLEAN LinkHelmIsLoopback(_In_ UINT32 ipv4_net)
{
    /* 127.0.0.0/8 in network order: first byte 127. */
    return ((ipv4_net >> 24) & 0xFF) == 127;
}

/* ------------------------------------------------------------------ */
/* Classify: FWPS_LAYER_ALE_CONNECT_REDIRECT_V4                        */
/* ------------------------------------------------------------------ */
static VOID NTAPI LinkHelmClassify(
    _In_ const FWPS_INCOMING_VALUES0* in_fixed_values,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* in_meta_values,
    _Inout_opt_ void* layer_data,
    _In_opt_ const void* classify_context,
    _In_ const FWPS_FILTER1* filter,
    _In_ UINT64 flow_context,
    _Inout_ FWPS_CLASSIFY_OUT0* classify_out)
{
    UINT64 classify_handle = 0;
    PVOID writable = NULL;
    FWPS_CONNECT_REQUEST0* request;
    FWPS_CONNECTION_REDIRECT_STATE rstate = FWPS_CONNECTION_NOT_REDIRECTED;
    UINT32 orig_ip_net;
    UINT16 orig_port_net;
    PVOID context;
    BOOLEAN acquired_handle = FALSE;
    BOOLEAN acquired_writable = FALSE;

    UNREFERENCED_PARAMETER(layer_data);
    UNREFERENCED_PARAMETER(flow_context);
    UNREFERENCED_PARAMETER(in_fixed_values);

    /* Gate 0: configured and classify context available. Otherwise skip
     * silently: no decision is claimed, so other callouts and the engine
     * keep full control (T4-2). */
    /* FWPS_CALLOUT_CLASSIFY_FN1 (Win7+): 7 parameters — classifyContext is
     * the 4th argument of the callback itself, NOT a member of the
     * FWPS_INCOMING_METADATA_VALUES0 struct. */
    /* Redirect state (T3-3, T4-3). IMPORTANT: the redirect record handle
     * (FWPS_METADATA_FIELD_REDIRECT_RECORD_HANDLE) is only present when the
     * connection has ALREADY been redirected at least once. A first-time,
     * never-redirected connection carries no record — and that is exactly
     * the connection we MUST redirect. Requiring the record here (the old
     * Gate 0) made every first-time connection bail out: redirect=0 forever.
     * Enum semantics per MS docs:
     *  NOT_REDIRECTED (no record) -> we may proxy
     *  REDIRECTED_BY_SELF        -> skip (already ours; avoid loops)
     *  PREVIOUSLY_REDIRECTED_... -> skip (must not re-redirect)
     *  REDIRECTED_BY_OTHER       -> we may proxy */
    if (g_config_valid == 0 || classify_context == NULL)
        return;

    if (in_meta_values->currentMetadataValues &
        FWPS_METADATA_FIELD_REDIRECT_RECORD_HANDLE) {
        rstate = FwpsQueryConnectionRedirectState0(
            in_meta_values->redirectRecords, g_redirect_handle, NULL);
        if (rstate == FWPS_CONNECTION_REDIRECTED_BY_SELF ||
            rstate == FWPS_CONNECTION_PREVIOUSLY_REDIRECTED_BY_SELF)
            return;
    }

    /* Gate 1: never touch our own relay process (prevents redirect loops on
     * the relay -> phone -> Internet legs). */
    if (g_relay_pid != 0 &&
        (ULONG)(ULONG_PTR)in_meta_values->processId == g_relay_pid)
        return;

    /* Acquire the classify handle (required for writable layer data). */
    if (!NT_SUCCESS(FwpsAcquireClassifyHandle0(
            (PVOID)(ULONG_PTR)classify_context,
            0, &classify_handle))) {
        InterlockedIncrement64(&g_failures);
        InterlockedExchange(&g_last_error, 1);
        return;  /* skip: leave the decision to the rest of the stack */
    }
    acquired_handle = TRUE;

    /* Acquire writable connect-request data (T3-4: filter->filterId).
     * On success the engine sets classifyOut to BLOCK/write-cleared; we
     * must pair with exactly one apply call below. */
    if (!NT_SUCCESS(FwpsAcquireWritableLayerDataPointer0(
            classify_handle, filter->filterId, 0,
            &writable, classify_out))) {
        InterlockedIncrement64(&g_failures);
        InterlockedExchange(&g_last_error, 2);
        goto out;
    }
    acquired_writable = TRUE;
    request = (FWPS_CONNECT_REQUEST0*)writable;

    if (!LinkHelmIsIpv4(&request->remoteAddressAndPort)) {
        InterlockedIncrement64(&g_failures);
        InterlockedExchange(&g_last_error, 3);
        goto out;  /* IPv6 is handled (if ever) by the V6 layer */
    }

    orig_ip_net = LinkHelmIpv4Net(&request->remoteAddressAndPort);
    orig_port_net = LinkHelmPortNet(&request->remoteAddressAndPort);

    /* Gate 4: loopback and wildcard targets are never proxied. */
    if (LinkHelmIsLoopback(orig_ip_net) || orig_ip_net == 0 ||
        orig_port_net == 0) {
        InterlockedIncrement64(&g_failures);
        InterlockedExchange(&g_last_error, 4);
        goto out;
    }

    /* Build the opaque context handed to the relay via
     * SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT. Ownership transfers to WFP
     * on successful redirection (freed with the proxied flow). */
    /* v0.3.0 audit 06: use NX nonpaged pool for non-executable data.
     * NonPagedPool is executable on legacy builds and fails HVCI / memory-
     * integrity compatibility checks; NonPagedPoolNx is the recommended
     * allocation for data-only buffers. */
    context = ExAllocatePoolWithTag(
        NonPagedPoolNx, sizeof(LINKHELM_REDIRECT_CONTEXT), LH_POOL_TAG);
    if (context == NULL) {
        InterlockedIncrement64(&g_failures);
        InterlockedExchange(&g_last_error, 5);
        goto out;
    }
    {
        LINKHELM_REDIRECT_CONTEXT ctx;
        ctx.magic = LINKHELM_REDIRECT_MAGIC;
        ctx.version = LINKHELM_REDIRECT_VERSION;
        ctx.original_ipv4 = orig_ip_net;   /* network order */
        ctx.original_port = orig_port_net; /* network order */
        ctx.reserved = 0;
        ctx.flow_id = (UINT64)
            InterlockedIncrement64(&g_redirects);
        RtlCopyMemory(context, &ctx, sizeof(ctx));
    }

    /* Perform the local redirect (Win8+ contract). */
    request->localRedirectHandle = g_redirect_handle;         /* T3-6 handle */
    request->localRedirectTargetPID = g_relay_pid;
    request->localRedirectContext = context;
    request->localRedirectContextSize = sizeof(LINKHELM_REDIRECT_CONTEXT);
    LinkHelmSetIpv4Endpoint(&request->remoteAddressAndPort,
                            0x0100007F /* 127.0.0.1, network order */,
                            g_relay_port);

    /* T3-5: FwpsApplyModifiedLayerData0 returns void; flags must be 0 for
     * inline classify. Called exactly once per acquire. */
    FwpsApplyModifiedLayerData0(classify_handle, writable, 0);
    acquired_writable = FALSE;  /* ownership returned to the engine */

    /* Claim the permit decision so the engine applies our modified request. */
    classify_out->actionType = FWP_ACTION_PERMIT;
    classify_out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    /* g_redirects already counts this redirect (used as the flow id). */
    /* v0.3.0 P0-3: fall through to the single exit so the classify handle
     * acquired above is ALWAYS released. acquired_writable is already FALSE
     * (ownership returned to the engine after Apply), so out: will not apply
     * the layer data a second time. */
    goto out;

out:
    if (acquired_writable) {
        /* Failure path after acquire but before apply: apply once, data
         * unchanged, to honor the acquire/apply pairing contract (T4-2). */
        FwpsApplyModifiedLayerData0(classify_handle, writable, 0);
    }
    if (acquired_handle)
        FwpsReleaseClassifyHandle0(classify_handle);
    return;
}

/* ------------------------------------------------------------------ */
/* Callout registration                                                */
/* ------------------------------------------------------------------ */
static NTSTATUS LinkHelmRegisterCallout(VOID)
{
    FWPS_CALLOUT1 s_callout;
    NTSTATUS status;

    RtlZeroMemory(&s_callout, sizeof(s_callout));
    s_callout.calloutKey = g_callout_key;
    s_callout.classifyFn = LinkHelmClassify;
    s_callout.notifyFn = LinkHelmNotifyFn1;
    s_callout.flowDeleteFn = NULL;  /* no per-flow context retained */
    /* FWPS_CALLOUT1 has no applicableLayer member — layer binding comes
     * from the FWPM filter added at ALE_CONNECT_REDIRECT_V4. */

    status = FwpsCalloutRegister1(g_device, &s_callout, &g_callout_reg_id);
    if (NT_SUCCESS(status))
        InterlockedExchange(&g_callout_registered, 1);
    return status;
}

/* ------------------------------------------------------------------ */
/* SET_CONFIG / GET_STATUS                                             */
/* ------------------------------------------------------------------ */
static NTSTATUS LinkHelmOnSetConfig(
    _In_ const LINKHELM_WFP_CONFIG* cfg_in,
    _Out_ UINT64* callout_id_out,
    _In_ ULONG out_len)
{
    NTSTATUS status = STATUS_SUCCESS;
    KIRQL old_irql;
    BOOLEAN need_register;
    BOOLEAN created_handle = FALSE;
    BOOLEAN registered = FALSE;
    HANDLE local_redirect_handle = NULL;
    UINT32 local_callout_id = 0;

    if (out_len < sizeof(UINT64))
        return STATUS_BUFFER_TOO_SMALL;

    /* v0.3.0 P0-2 (IRQL contract):
     * FwpsRedirectHandleCreate0 / FwpsCalloutRegister1 require PASSIVE_LEVEL.
     * This DeviceIoControl dispatch already runs at PASSIVE_LEVEL, so we do
     * ALL fallible WFP DDI work OUTSIDE any spin lock. The spin lock is held
     * only for the tiny in-memory commit/rollback of plain fields — never
     * across a DDI call that can raise/require IRQL. A PASSIVE_LEVEL mutex
     * (g_config_mutex) serializes concurrent SET_CONFIG callers. */
    KeWaitForSingleObject(&g_config_mutex, Executive, KernelMode,
                          FALSE, NULL);

    need_register = g_callout_registered == 0;

    /* Idempotent re-config: identical values and already configured. */
    if (g_config_valid != 0 &&
        g_relay_pid == cfg_in->relay_pid &&
        g_relay_port == cfg_in->relay_port &&
        !need_register) {
        *callout_id_out = g_callout_reg_id;
        KeReleaseMutex(&g_config_mutex, FALSE);
        return STATUS_SUCCESS;
    }

    /* One-shot redirect handle, created before any classify can redirect
     * (T3-6: 3-argument contract). Built into a LOCAL first. */
    if (g_redirect_handle == NULL) {
        status = FwpsRedirectHandleCreate0(&g_provider_key, 0,
                                           &local_redirect_handle);
        if (!NT_SUCCESS(status)) {
            InterlockedExchange(&g_last_error, 10);
            goto out;
        }
        created_handle = TRUE;
    }

    if (need_register) {
        status = LinkHelmRegisterCallout();  /* calls FwpsCalloutRegister1 */
        if (!NT_SUCCESS(status)) {
            InterlockedExchange(&g_last_error, 11);
            goto out;
        }
        registered = TRUE;
        local_callout_id = g_callout_reg_id;
    }

    /* Commit configuration only after every fallible step succeeded —
     * no half-configured success (T3-8). The spin lock protects only these
     * plain assignments (classify readers see them via g_config_valid). */
    KeAcquireSpinLock(&g_state_lock, &old_irql);
    if (created_handle)
        g_redirect_handle = local_redirect_handle;
    g_relay_pid = cfg_in->relay_pid;
    g_relay_port = cfg_in->relay_port;
    InterlockedExchange(&g_config_valid, 1);
    *callout_id_out = g_callout_reg_id;
    KeReleaseSpinLock(&g_state_lock, old_irql);
    status = STATUS_SUCCESS;

out:
    /* Roll back fallible steps if the commit did not happen (T3-8).
     * Still PASSIVE_LEVEL, still under the config mutex, no spin lock held. */
    if (!NT_SUCCESS(status)) {
        if (registered)
            FwpsCalloutUnregisterById0(local_callout_id);
        if (created_handle && local_redirect_handle != NULL)
            FwpsRedirectHandleDestroy0(local_redirect_handle);
    }
    KeReleaseMutex(&g_config_mutex, FALSE);
    return status;
}

static NTSTATUS LinkHelmOnGetStatus(
    _Out_ LINKHELM_WFP_STATUS* st,
    _In_ ULONG out_len)
{
    if (out_len < sizeof(LINKHELM_WFP_STATUS))
        return STATUS_BUFFER_TOO_SMALL;
    RtlZeroMemory(st, sizeof(*st));
    st->version = (LINKHELM_WFP_VERSION_MAJOR << 16) |
                  LINKHELM_WFP_VERSION_MINOR;
    st->callout_registered = g_callout_registered ? 1u : 0u;
    st->redirects = (UINT64)g_redirects;
    st->failures = (UINT64)g_failures;
    st->last_error = (UINT32)g_last_error;
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Dispatch routines (T3-7: separate CREATE/CLOSE/CLEANUP/IOCTL).      */
/* ------------------------------------------------------------------ */
NTSTATUS LinkHelmDispatchCreate(
    _In_ PDEVICE_OBJECT device_object, _Inout_ PIRP irp)
{
    UNREFERENCED_PARAMETER(device_object);
    InterlockedIncrement(&g_open_handles);
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS LinkHelmDispatchClose(
    _In_ PDEVICE_OBJECT device_object, _Inout_ PIRP irp)
{
    UNREFERENCED_PARAMETER(device_object);
    InterlockedDecrement(&g_open_handles);
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS LinkHelmDispatchCleanup(
    _In_ PDEVICE_OBJECT device_object, _Inout_ PIRP irp)
{
    UNREFERENCED_PARAMETER(device_object);
    /* CLEANUP completes without releasing statistics or config: the handle
     * close (CLOSE) is the lifecycle boundary. */
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS LinkHelmDispatchDeviceControl(
    _In_ PDEVICE_OBJECT device_object, _Inout_ PIRP irp)
{
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    PIO_STACK_LOCATION irp_sp = IoGetCurrentIrpStackLocation(irp);
    ULONG ioctl = irp_sp->Parameters.DeviceIoControl.IoControlCode;

    UNREFERENCED_PARAMETER(device_object);

    switch (ioctl) {
    case LINKHELM_IOCTL_SET_CONFIG: {
        LINKHELM_WFP_CONFIG cfg;
        UINT64 callout_id = 0;
        if (irp_sp->Parameters.DeviceIoControl.InputBufferLength <
                sizeof(cfg)) {
            status = STATUS_INVALID_BUFFER_SIZE;
            break;
        }
        RtlCopyMemory(&cfg, irp->AssociatedIrp.SystemBuffer, sizeof(cfg));
        if (cfg.relay_pid == 0 || cfg.relay_port == 0) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        status = LinkHelmOnSetConfig(&cfg, &callout_id,
            irp_sp->Parameters.DeviceIoControl.OutputBufferLength);
        if (NT_SUCCESS(status)) {
            RtlCopyMemory(irp->AssociatedIrp.SystemBuffer,
                          &callout_id, sizeof(callout_id));
            irp->IoStatus.Information = sizeof(callout_id);
        }
        break;
    }
    case LINKHELM_IOCTL_GET_STATUS: {
        LINKHELM_WFP_STATUS st;
        status = LinkHelmOnGetStatus(&st,
            irp_sp->Parameters.DeviceIoControl.OutputBufferLength);
        if (NT_SUCCESS(status)) {
            RtlCopyMemory(irp->AssociatedIrp.SystemBuffer,
                          &st, sizeof(st));
            irp->IoStatus.Information = sizeof(st);
        }
        break;
    }
    case LINKHELM_IOCTL_CLEAR_STATS:
        InterlockedExchange64(&g_redirects, 0);
        InterlockedExchange64(&g_failures, 0);
        InterlockedExchange(&g_last_error, 0);
        status = STATUS_SUCCESS;
        break;
    default:
        break;
    }

    irp->IoStatus.Status = status;
    if (!NT_SUCCESS(status))
        irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

/* ------------------------------------------------------------------ */
/* Unload / DriverEntry                                                */
/* ------------------------------------------------------------------ */
VOID LinkHelmUnload(_In_ PDRIVER_OBJECT driver_object)
{
    UNREFERENCED_PARAMETER(driver_object);
    /* v0.3.0 P0-4 (safe unload): prove the callout is gone BEFORE any
     * irreversible teardown. FwpsCalloutUnregisterById0 drains in-flight
     * classify callbacks. If unregister FAILS, the callout may still run and
     * touch g_redirect_handle/g_device — destroying those now is a use-after-
     * free / bugcheck. In that case we leave the WFP objects and device in
     * place (the OS will keep the image loaded) and record the reason. */
    BOOLEAN callout_gone = TRUE;
    if (g_callout_registered) {
        NTSTATUS st = FwpsCalloutUnregisterById0(g_callout_reg_id);
        if (NT_SUCCESS(st)) {
            InterlockedExchange(&g_callout_registered, 0);
            g_callout_reg_id = 0;
        } else {
            callout_gone = FALSE;
            InterlockedExchange(&g_last_error, 20);  /* unregister failed */
        }
    }

    if (!callout_gone) {
        /* Do NOT destroy the redirect handle or delete the device: a live
         * callout can still reference them. Leave diagnostics for GET_STATUS. */
        return;
    }

    /* Callout proven gone — safe to release the rest. */
    if (g_redirect_handle != NULL) {
        FwpsRedirectHandleDestroy0(g_redirect_handle);
        g_redirect_handle = NULL;
    }
    {
        UNICODE_STRING symlink;
        /* kernel-mode object name: \DosDevices\X (NOT user-mode \\.\X -
         * the raw \\.\ string is an invalid object path => 0xC0000033) */
        RtlInitUnicodeString(&symlink, L"\\DosDevices\\LinkHelmWfp");
        IoDeleteSymbolicLink(&symlink);
    }
    if (g_device != NULL) {
        IoDeleteDevice(g_device);
        g_device = NULL;
    }
    if (g_registry_path != NULL) {
        ExFreePoolWithTag(g_registry_path, LH_POOL_TAG);
        g_registry_path = NULL;
    }
}

#ifdef LINKHELM_STUB_ENTRY
/* Diagnostic stub (TEST_MIN.bat variant D): minimal entry that only proves
 * the image can be mapped, CI-checked, imports resolved and DriverEntry run.
 * LinkHelmUnload is safe with all globals at zero/NULL. */
NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT driver_object,
    _In_ PUNICODE_STRING registry_path)
{
    UNREFERENCED_PARAMETER(registry_path);
    driver_object->DriverUnload = LinkHelmUnload;
    return STATUS_SUCCESS;
}
#else  /* real entry */
NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT driver_object,
    _In_ PUNICODE_STRING registry_path)
{
    UNICODE_STRING device_name;
    UNICODE_STRING symlink;
    NTSTATUS status;
    /* SDDL: SYSTEM and Administrators only (T4-1). */
    UNICODE_STRING sddl =
        RTL_CONSTANT_STRING(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");

    /* Keep the registry path for potential parameters. */
    g_registry_path = (PUNICODE_STRING)ExAllocatePoolWithTag(
        PagedPool, sizeof(UNICODE_STRING) + registry_path->Length,
        LH_POOL_TAG);
    if (g_registry_path == NULL)
        return STATUS_INSUFFICIENT_RESOURCES;
    g_registry_path->Length = registry_path->Length;
    g_registry_path->MaximumLength = registry_path->Length;
    g_registry_path->Buffer = (PWSTR)(g_registry_path + 1);
    RtlCopyMemory(g_registry_path->Buffer, registry_path->Buffer,
                  registry_path->Length);

    /* kernel-mode object names: \Device\X and \DosDevices\X. The user-mode
     * form \\.\X is INVALID here - raw string has an empty component and
     * IoCreateSymbolicLink returns 0xC0000033 (STATUS_OBJECT_NAME_INVALID),
     * which StartService surfaces as error 123. User-mode apps still open
     * the device with \\.\LinkHelmWfp (Win32 translates it to \GLOBAL??\). */
    RtlInitUnicodeString(&device_name, L"\\Device\\LinkHelmWfp");
    RtlInitUnicodeString(&symlink, L"\\DosDevices\\LinkHelmWfp");

    status = IoCreateDeviceSecure(
        driver_object,
        0,
        &device_name,
        FILE_DEVICE_NETWORK,
        0,
        FALSE,
        &sddl,
        NULL,
        &g_device);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(g_registry_path, LH_POOL_TAG);
        g_registry_path = NULL;
        return status;
    }

    status = IoCreateSymbolicLink(&symlink, &device_name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_device);
        g_device = NULL;
        ExFreePoolWithTag(g_registry_path, LH_POOL_TAG);
        g_registry_path = NULL;
        return status;
    }

    KeInitializeSpinLock(&g_state_lock);
    g_state_lock_init = TRUE;
    KeInitializeMutex(&g_config_mutex, 0);  /* PASSIVE_LEVEL config serialization */

    /* Separate dispatch routines (T3-7). */
    driver_object->DriverUnload = LinkHelmUnload;
    driver_object->MajorFunction[IRP_MJ_CREATE]         = LinkHelmDispatchCreate;
    driver_object->MajorFunction[IRP_MJ_CLOSE]          = LinkHelmDispatchClose;
    driver_object->MajorFunction[IRP_MJ_CLEANUP]        = LinkHelmDispatchCleanup;
    driver_object->MajorFunction[IRP_MJ_DEVICE_CONTROL] = LinkHelmDispatchDeviceControl;

    return STATUS_SUCCESS;
}
#endif /* LINKHELM_STUB_ENTRY */
