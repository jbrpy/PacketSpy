/*
 * capture.h -- in-driver Ethernet frame capture ring.
 */
#ifndef _PS_CAPTURE_H_
#define _PS_CAPTURE_H_

#include "ps_proto.h"

/* Allocate the capture buffer. Non-fatal: on failure the filter still
 * loads and passes traffic, but no frames are buffered. */
NTSTATUS
PsCaptureInitialize(
    VOID
    );

/* Free the buffer after NDIS has deregistered the filter (no callbacks). */
VOID
PsCaptureShutdown(
    VOID
    );

/* Copy every NET_BUFFER of an NBL chain into the ring. Called from the
 * send/receive handlers at IRQL <= DISPATCH_LEVEL. Read-only on the NBL. */
VOID
PsCaptureNbl(
    _In_ PNET_BUFFER_LIST NetBufferLists,
    _In_ ULONG Direction,
    _In_ NET_IFINDEX IfIndex
    );

/* Drain complete records into the user output buffer (METHOD_BUFFERED).
 * Records that do not fit remain buffered. Returns STATUS_BUFFER_TOO_SMALL
 * if the output cannot even hold a batch header. */
NTSTATUS
PsCaptureRead(
    _Out_writes_bytes_(OutputLength) PVOID OutputBuffer,
    _In_ ULONG OutputLength,
    _Out_ PULONG BytesReturned
    );

/* Fill a PS_STATS block. */
NTSTATUS
PsCaptureStats(
    _Out_writes_bytes_(OutputLength) PVOID OutputBuffer,
    _In_ ULONG OutputLength,
    _Out_ PULONG BytesReturned
    );

#endif /* _PS_CAPTURE_H_ */
