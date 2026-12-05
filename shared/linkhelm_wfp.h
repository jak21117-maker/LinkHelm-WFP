// LinkHelm-WFP — shared contract between the user-mode relay and the WFP
// connect-redirect callout driver. MIT licensed (same as the project).
//
// This header is intentionally free of WDK/Winsock dependencies so both the
// user-mode C++ build and the kernel driver build can include it.
#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Object identity. Every WFP object created by LinkHelm-WFP uses this
// provider key; cleanup must never touch another product's objects.
// {bde20653-7d57-4042-9b4c-81167ecdab07}
#define LINKHELM_WFP_PROVIDER_KEY \
    { 0xbde20653, 0x7d57, 0x4042, { 0x9b, 0x4c, 0x81, 0x16, 0x7e, 0xcd, 0xab, 0x07 } }
// {ad305a31-734c-4119-8a05-6c93ff6831d6}
#define LINKHELM_WFP_SUBLAYER_KEY \
    { 0xad305a31, 0x734c, 0x4119, { 0x8a, 0x05, 0x6c, 0x93, 0xff, 0x68, 0x31, 0xd6 } }
// {c409d2db-70aa-45bf-907b-c2ef8d812ddc}
#define LINKHELM_WFP_CALLOUT_KEY \
    { 0xc409d2db, 0x70aa, 0x45bf, { 0x90, 0x7b, 0xc2, 0xef, 0x8d, 0x81, 0x2d, 0xdc } }
// {35a7fce7-360a-46f9-a328-0dd3feee4dc3}
#define LINKHELM_WFP_FILTER_KEY \
    { 0x35a7fce7, 0x360a, 0x46f9, { 0xa3, 0x28, 0x0d, 0xd3, 0xfe, 0xee, 0x4d, 0xc3 } }
// Device interface GUID used by CreateFile from user mode.
// {645502f9-5564-4a3f-aab7-abdf00066279}
#define LINKHELM_WFP_DEVICE_INTERFACE \
    { 0x645502f9, 0x5564, 0x4a3f, { 0xaa, 0xb7, 0xab, 0xdf, 0x00, 0x06, 0x62, 0x79 } }

// Management-layer GUID for ALE_CONNECT_REDIRECT_V4 (Windows SDK fwptypes.h
// value; not declared by every MinGW sysroot).
// {c6e63c8c-b784-4562-aa7d-0a67cfcaf9a3}
#define LINKHELM_FWPM_LAYER_CONNECT_REDIRECT_V4 \
    { 0xc6e63c8c, 0xb784, 0x4562, { 0xaa, 0x7d, 0x0a, 0x67, 0xcf, 0xca, 0xf9, 0xa3 } }

#define LINKHELM_WFP_DRIVER_SERVICE_NAME "LinkHelmWfp"
#define LINKHELM_WFP_DEVICE_PATH "\\\\.\\LinkHelmWfp"
#define LINKHELM_WFP_VERSION_MAJOR 1
#define LINKHELM_WFP_VERSION_MINOR 1  // beta0.1.0: WDK-contract revision

// Redirect context stored by the callout in
// FWPS_CONNECT_REQUEST0.localRedirectContext and retrieved by the relay with
// SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT (0x980000dd).
//
// Byte-order contract (audit table 5 correction):
//   * magic / version / flow_id / reserved are LOCAL-endian ABI fields —
//     they are never interpreted as network data.
//   * original_ipv4 and original_port are NETWORK byte order, matching the
//     sockaddr API on both sides.
#define LINKHELM_REDIRECT_MAGIC 0x4C485746u  // "LHWF" (local ABI marker)
#define LINKHELM_REDIRECT_VERSION 1u
typedef struct LINKHELM_REDIRECT_CONTEXT_ {
    uint32_t magic;            // local ABI: LINKHELM_REDIRECT_MAGIC
    uint32_t version;          // local ABI: LINKHELM_REDIRECT_VERSION
    uint32_t original_ipv4;    // network order
    uint16_t original_port;    // network order
    uint16_t reserved;         // must be 0 (validated by the relay)
    uint64_t flow_id;          // local ABI: driver-side monotonic counter
} LINKHELM_REDIRECT_CONTEXT;

// Configuration sent to the driver before WFP objects are created.
typedef struct LINKHELM_WFP_CONFIG_ {
    uint32_t relay_pid;        // local proxy process (localRedirectTargetPID)
    uint16_t relay_port;       // loopback TCP port, network order
    uint16_t reserved;
} LINKHELM_WFP_CONFIG;

typedef struct LINKHELM_WFP_STATUS_ {
    uint32_t version;
    uint32_t callout_registered;
    uint64_t redirects;
    uint64_t failures;
    uint32_t last_error;
} LINKHELM_WFP_STATUS;

// CTL_CODE(FILE_DEVICE_NETWORK, 0x800..0x802, METHOD_BUFFERED, FILE_ANY_ACCESS).
// FILE_DEVICE_NETWORK = 0x12 => 0x00122000 base. The device object carries a
// restrictive SDDL (SYSTEM + Administrators only), so FILE_ANY_ACCESS here is
// not a privilege hole; the device ACL is the security boundary (audit 05/08).
#define LINKHELM_IOCTL_SET_CONFIG  0x00122000u
#define LINKHELM_IOCTL_GET_STATUS  0x00122004u
#define LINKHELM_IOCTL_CLEAR_STATS 0x00122008u

#ifdef __cplusplus
}
#endif

// Layout guards: the driver and the relay must agree on the exact binary
// contract. These compile in user-mode C++ builds; the driver includes the
// C-compatible portion above and enforces the same sizes via typedef tricks.
#if defined(__cplusplus) && !defined(LINKHELM_WFP_KERNEL_BUILD)
static_assert(sizeof(LINKHELM_REDIRECT_CONTEXT) == 24,
              "LINKHELM_REDIRECT_CONTEXT layout must match driver.c");
static_assert(sizeof(LINKHELM_WFP_CONFIG) == 8,
              "LINKHELM_WFP_CONFIG layout must match driver.c");
static_assert(sizeof(LINKHELM_WFP_STATUS) == 32,
              "LINKHELM_WFP_STATUS layout must match driver.c");
#endif
