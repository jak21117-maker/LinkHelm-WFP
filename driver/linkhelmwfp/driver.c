/*
 * LinkHelm-WFP — minimal WFP ALE_CONNECT_REDIRECT_V4 callout driver (MIT).
 *
 * Scope: connection-level redirection only. No packet capture/injection,
 * no DNS/UDP handling, no SOCKS5. The user-mode relay owns all application
 * semantics. See README.md and ../../docs/WFP_MIGRATION.md.
 */
#include <ntddk.h>
#include <fwpmk.h>
#include <fwpsk.h>

#include "../../shared/linkhelm_wfp.h"

#define LINKHELM_TAG 'pFWL'   /* "WLFp" */

#ifndef AF_INET
#define AF_INET 2
#endif
/* WFP stores endpoints in SOCKADDR_STORAGE; this matches WinSock SOCKADDR_IN
 * layout and avoids pulling user-mode winsock2.h into a kernel build. */
typedef struct LINKHELM_SOCKADDR_IN_ {
    USHORT sin_family;
    USHORT sin_port;
    ULONG sin_addr;
    UCHAR sin_zero[8];
} LINKHELM_SOCKADDR_IN;

static PDEVICE_OBJECT g_device = NULL;
static PDEVICE_OBJECT g_callout_device = NULL;
static HANDLE g_redirect_handle = NULL;
static UINT32 g_callout_id = 0;
static LINKHELM_WFP_CONFIG g_config = {0};
static volatile LONG g_registered = 0;
static UINT64 g_redirects = 0;
static UINT64 g_failures = 0;
static ULONG g_last_error = 0;
static const GUID g_callout_key = LINKHELM_WFP_CALLOUT_KEY;

static void NTAPI LinkHelmNotify(
    FWPS_CALLOUT_NOTIFY_TYPE notifyType,
    const GUID* filterKey,
    const FWPS_FILTER1* filter);

static void NTAPI LinkHelmClassify(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    void* layerData,
    const void* classifyContext,
    const FWPS_FILTER1* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut);

static void NTAPI LinkHelmFlowDelete(UINT16 layerId, UINT32 calloutId,
                                     UINT64 flowContext);

static NTSTATUS LinkHelmRegisterCallout(void) {
    FWPS_CALLOUT1 callout;
    NTSTATUS status;

    if (g_registered) return STATUS_SUCCESS;
    if (!g_config.relay_pid || !g_config.relay_port) return STATUS_INVALID_PARAMETER;

    RtlZeroMemory(&callout, sizeof(callout));
    callout.calloutKey = g_callout_key;
    callout.classifyFn = LinkHelmClassify;
    callout.notifyFn = LinkHelmNotify;
    callout.flowDeleteFn = LinkHelmFlowDelete;

    status = FwpsCalloutRegister1(g_callout_device, &callout, &g_callout_id);
    if (!NT_SUCCESS(status)) {
        g_last_error = status;
        return status;
    }
    InterlockedExchange(&g_registered, 1);
    return STATUS_SUCCESS;
}

static BOOLEAN IsPrivateOrLoopback(UINT32 addr_net) {
    UINT32 a = RtlUlongByteSwap(addr_net);  /* host order */
    if ((a & 0xFF000000u) == 0x7F000000u) return TRUE;   /* 127/8 */
    if ((a & 0xFFFF0000u) == 0xA9FE0000u) return TRUE;   /* 169.254/16 */
    if ((a & 0xFF000000u) == 0x0A000000u) return TRUE;   /* 10/8 */
    if ((a & 0xFFF00000u) == 0xAC100000u) return TRUE;   /* 172.16/12 */
    if ((a & 0xFFFF0000u) == 0xC0A80000u) return TRUE;   /* 192.168/16 */
    return FALSE;
}

static void NTAPI LinkHelmClassify(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    void* layerData,
    const void* classifyContext,
    const FWPS_FILTER1* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut)
{
    FWPS_CONNECT_REQUEST0* request = NULL;
    HANDLE classify_handle = NULL;
    LINKHELM_REDIRECT_CONTEXT* ctx = NULL;
    FWPS_CONNECTION_REDIRECT_STATE state = FWPS_CONNECTION_REDIRECT_STATE_MAX;
    LINKHELM_SOCKADDR_IN* remote;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(inFixedValues);
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(flowContext);

    if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE)) return;

    /* Never redirect an already redirected connection (no proxy loops). */
    if (g_redirect_handle) {
        status = FwpsQueryConnectionRedirectState0(inMetaValues, g_redirect_handle,
                                                   NULL, &state);
        if (NT_SUCCESS(status) && state != FWPS_CONNECTION_REDIRECT_STATE_NONE) {
            classifyOut->actionType = FWP_ACTION_PERMIT;
            classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
            return;
        }
    }

    status = FwpsAcquireClassifyHandle0((void*)classifyContext, 0, &classify_handle);
    if (!NT_SUCCESS(status)) {
        InterlockedIncrement64(&g_failures);
        g_last_error = status;
        return;  /* fail closed: no permit without a redirect */
    }

    status = FwpsAcquireWritableLayerDataPointer0(
        classify_handle, FWPS_LAYER_ALE_CONNECT_REDIRECT_V4, 0,
        (PVOID*)&request, classifyOut);
    if (!NT_SUCCESS(status) || !request) {
        FwpsReleaseClassifyHandle0(classify_handle);
        InterlockedIncrement64(&g_failures);
        g_last_error = status;
        return;
    }

    remote = (LINKHELM_SOCKADDR_IN*)&request->remoteAddressAndPort;
    if (remote->sin_family != AF_INET ||
        IsPrivateOrLoopback(remote->sin_addr.S_un.S_addr) ||
        remote->sin_port == g_config.relay_port) {
        /* Local, private and relay-bound traffic keeps its native route. */
        classifyOut->actionType = FWP_ACTION_PERMIT;
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        FwpsApplyModifiedLayerData0(classify_handle, request, 0);
        FwpsReleaseClassifyHandle0(classify_handle);
        return;
    }

    ctx = (LINKHELM_REDIRECT_CONTEXT*)ExAllocatePoolWithTag(
        NonPagedPoolNx, sizeof(LINKHELM_REDIRECT_CONTEXT), LINKHELM_TAG);
    if (!ctx) {
        FwpsReleaseClassifyHandle0(classify_handle);
        InterlockedIncrement64(&g_failures);
        return;
    }
    ctx->magic = LINKHELM_REDIRECT_MAGIC;
    ctx->version = (LINKHELM_WFP_VERSION_MAJOR << 16) | LINKHELM_WFP_VERSION_MINOR;
    ctx->original_ipv4 = remote->sin_addr.S_un.S_addr;
    ctx->original_port = remote->sin_port;
    ctx->reserved = 0;
    ctx->flow_id = InterlockedIncrement64(&g_redirects);

    request->localRedirectContext = ctx;
    request->localRedirectContextSize = sizeof(LINKHELM_REDIRECT_CONTEXT);
    request->localRedirectTargetPID = g_config.relay_pid;
    if (g_redirect_handle) request->localRedirectHandle = g_redirect_handle;

    /* Redirect to 127.0.0.1:relay_port. The relay validates the context. */
    {
        LINKHELM_SOCKADDR_IN* local =
            (LINKHELM_SOCKADDR_IN*)&request->localAddressAndPort;
        LINKHELM_SOCKADDR_IN* dst =
            (LINKHELM_SOCKADDR_IN*)&request->remoteAddressAndPort;
        if (local->sin_family != AF_INET) local->sin_family = AF_INET;
        dst->sin_family = AF_INET;
        dst->sin_addr.S_un.S_addr = RtlUlongByteSwap(0x7F000001u);
        dst->sin_port = g_config.relay_port;
    }

    status = FwpsApplyModifiedLayerData0(
        classify_handle, request, FWPS_CLASSIFY_FLAG_REAUTHORIZE_IF_MODIFIED_BY_OTHERS);
    FwpsReleaseClassifyHandle0(classify_handle);

    if (!NT_SUCCESS(status)) {
        InterlockedIncrement64(&g_failures);
        g_last_error = status;
        return;
    }
    classifyOut->actionType = FWP_ACTION_PERMIT;
    classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
}

static void NTAPI LinkHelmNotify(
    FWPS_CALLOUT_NOTIFY_TYPE notifyType,
    const GUID* filterKey,
    const FWPS_FILTER1* filter)
{
    UNREFERENCED_PARAMETER(notifyType);
    UNREFERENCED_PARAMETER(filterKey);
    UNREFERENCED_PARAMETER(filter);
}

static void NTAPI LinkHelmFlowDelete(UINT16 layerId, UINT32 calloutId,
                                     UINT64 flowContext) {
    UNREFERENCED_PARAMETER(layerId);
    UNREFERENCED_PARAMETER(calloutId);
    UNREFERENCED_PARAMETER(flowContext);
    /* Redirect contexts are owned by WFP and released with the redirect
     * record; no LinkHelm-specific flow state is kept in the driver. */
}

static NTSTATUS LinkHelmDeviceControl(PDEVICE_OBJECT device, PIRP irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG bytes = 0;

    UNREFERENCED_PARAMETER(device);
    switch (stack->Parameters.DeviceIoControl.IoControlCode) {
    case LINKHELM_IOCTL_SET_CONFIG: {
        LINKHELM_WFP_CONFIG cfg;
        UINT64 callout_id = 0;
        if (stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(cfg)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        RtlCopyMemory(&cfg, irp->AssociatedIrp.SystemBuffer, sizeof(cfg));
        if (!cfg.relay_pid || !cfg.relay_port) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        g_config = cfg;
        status = FwpsRedirectHandleCreate0(&g_redirect_handle);
        if (!NT_SUCCESS(status)) { g_last_error = status; break; }
        status = LinkHelmRegisterCallout();
        if (!NT_SUCCESS(status)) break;
        callout_id = g_callout_id;
        RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, &callout_id, sizeof(callout_id));
        bytes = sizeof(callout_id);
        break;
    }
    case LINKHELM_IOCTL_GET_STATUS: {
        LINKHELM_WFP_STATUS st;
        RtlZeroMemory(&st, sizeof(st));
        st.version = (LINKHELM_WFP_VERSION_MAJOR << 16) | LINKHELM_WFP_VERSION_MINOR;
        st.callout_registered = (ULONG)g_registered;
        st.redirects = g_redirects;
        st.failures = g_failures;
        st.last_error = g_last_error;
        if (stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(st)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, &st, sizeof(st));
        bytes = sizeof(st);
        status = STATUS_SUCCESS;
        break;
    }
    case LINKHELM_IOCTL_CLEAR_STATS:
        g_redirects = 0;
        g_failures = 0;
        g_last_error = 0;
        status = STATUS_SUCCESS;
        break;
    default:
        break;
    }
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = bytes;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static void LinkHelmUnload(PDRIVER_OBJECT driver) {
    UNICODE_STRING link;
    if (g_registered) {
        FwpsCalloutUnregisterById0(g_callout_id);
        g_registered = 0;
    }
    if (g_redirect_handle) {
        FwpsRedirectHandleDestroy0(g_redirect_handle);
        g_redirect_handle = NULL;
    }
    RtlInitUnicodeString(&link, L"\\DosDevices\\LinkHelmWfp");
    IoDeleteSymbolicLink(&link);
    if (driver->DeviceObject) IoDeleteDevice(driver->DeviceObject);
    g_device = NULL;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry) {
    UNICODE_STRING name, link;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(registry);
    RtlInitUnicodeString(&name, L"\\Device\\LinkHelmWfp");
    status = IoCreateDevice(driver, 0, &name, FILE_DEVICE_NETWORK,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &g_device);
    if (!NT_SUCCESS(status)) return status;

    RtlInitUnicodeString(&link, L"\\DosDevices\\LinkHelmWfp");
    status = IoCreateSymbolicLink(&link, &name);
    if (!NT_SUCCESS(status)) { IoDeleteDevice(g_device); return status; }

    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = LinkHelmDeviceControl;
    driver->MajorFunction[IRP_MJ_CREATE] = LinkHelmDeviceControl;
    driver->MajorFunction[IRP_MJ_CLOSE] = LinkHelmDeviceControl;
    driver->DriverUnload = LinkHelmUnload;
    g_callout_device = g_device;
    return STATUS_SUCCESS;
}
