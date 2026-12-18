/*
 * capture.c -- simple linear frame buffer for PacketSpyCap.
 *
 * Design (first version, deliberately simple and safe):
 *  - One non-paged buffer protected by one NDIS spinlock.
 *  - Writers (send/receive paths, possibly DISPATCH_LEVEL) append complete
 *    records. If there is not enough room, the frame is counted as dropped
 *    and the original packet flow is never blocked.
 *  - The user reader (PASSIVE_LEVEL IOCTL) copies out all complete records
 *    that fit, then memmoves any remainder to the front.
 *
 * No per-frame allocation happens on the hot path.
 */

#include "precomp.h"
#include "capture.h"

#define PS_POOL_TAG                 'aCSP'  /* 'PSCa' */
#define PS_RING_CAPACITY            (8u * 1024u * 1024u)
#define PS_DEFAULT_SNAPLEN          65535u
#define PS_RECORD_ALIGN             8u
#define PS_ALIGN_UP(_x)             (((_x) + (PS_RECORD_ALIGN - 1)) & ~(SIZE_T)(PS_RECORD_ALIGN - 1))

static NDIS_SPIN_LOCK   g_PsLock;
static PUCHAR           g_PsBuffer = NULL;
static SIZE_T           g_PsWrite = 0;       /* valid bytes in buffer */
static ULONG            g_PsSnapLen = PS_DEFAULT_SNAPLEN;
static volatile LONG64  g_PsFrames = 0;
static volatile LONG64  g_PsDropped = 0;

NTSTATUS
PsCaptureInitialize(
    VOID
    )
{
    NdisAllocateSpinLock(&g_PsLock);

    g_PsBuffer = (PUCHAR)NdisAllocateMemoryWithTagPriority(
                    FilterDriverHandle,
                    PS_RING_CAPACITY,
                    PS_POOL_TAG,
                    NormalPoolPriority);

    if (g_PsBuffer == NULL)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    NdisZeroMemory(g_PsBuffer, PS_RING_CAPACITY);
    g_PsWrite = 0;
    g_PsFrames = 0;
    g_PsDropped = 0;

    return STATUS_SUCCESS;
}

VOID
PsCaptureShutdown(
    VOID
    )
{
    /* NDIS has deregistered the filter and the control device is gone,
     * so no writer/reader can be running here. */
    if (g_PsBuffer != NULL)
    {
        NdisFreeMemory(g_PsBuffer, 0, 0);
        g_PsBuffer = NULL;
    }
    g_PsWrite = 0;
    NdisFreeSpinLock(&g_PsLock);
}

/* Copy one NET_BUFFER into the ring. Caller iterates NBL/NB. */
static
VOID
PsCaptureOneNetBuffer(
    _In_ PNET_BUFFER NetBuffer,
    _In_ ULONG Direction,
    _In_ NET_IFINDEX IfIndex
    )
{
    ULONG           origLength;
    ULONG           capLength;
    SIZE_T          recordTotal;
    PPS_RECORD      header;
    PUCHAR          dataDest;
    PVOID           mapped;
    LARGE_INTEGER   timeStamp;

    if (g_PsBuffer == NULL)
    {
        return;
    }

    origLength = NET_BUFFER_DATA_LENGTH(NetBuffer);
    if (origLength == 0)
    {
        return;
    }

    capLength = (origLength > g_PsSnapLen) ? g_PsSnapLen : origLength;
    recordTotal = PS_ALIGN_UP(PS_RECORD_SIZE + (SIZE_T)capLength);

    NdisGetCurrentSystemTime(&timeStamp);

    NdisAcquireSpinLock(&g_PsLock);

    if (g_PsWrite + recordTotal > PS_RING_CAPACITY)
    {
        g_PsDropped++;
        NdisReleaseSpinLock(&g_PsLock);
        return;
    }

    header = (PPS_RECORD)(g_PsBuffer + g_PsWrite);
    dataDest = g_PsBuffer + g_PsWrite + PS_RECORD_SIZE;

    header->Magic = PS_RECORD_MAGIC;
    header->Direction = Direction;
    header->IfIndex = (ULONG)IfIndex;
    header->OrigLength = origLength;
    header->CapLength = capLength;
    header->Reserved = 0;
    header->Time100ns = (ULONG64)timeStamp.QuadPart;

    /*
     * Ask NDIS for a contiguous view of the payload. When the buffer is
     * already contiguous it returns an internal pointer (we copy it into
     * our ring); otherwise NdisGetDataBuffer copies into dataDest itself
     * and returns dataDest.
     */
    mapped = NdisGetDataBuffer(
                NetBuffer,
                capLength,
                dataDest,
                1,      /* byte alignment */
                0);     /* offset into the NB */

    if (mapped == NULL)
    {
        g_PsDropped++;
        NdisReleaseSpinLock(&g_PsLock);
        return;
    }

    if (mapped != dataDest)
    {
        NdisMoveMemory(dataDest, mapped, capLength);
    }

    /* Zero alignment padding so user-mode parsing sees deterministic bytes. */
    {
        SIZE_T used = PS_RECORD_SIZE + (SIZE_T)capLength;
        SIZE_T aligned = PS_ALIGN_UP(used);
        if (aligned > used)
        {
            NdisZeroMemory(g_PsBuffer + g_PsWrite + used, aligned - used);
        }
        g_PsWrite += aligned;
    }

    g_PsFrames++;

    NdisReleaseSpinLock(&g_PsLock);
}

VOID
PsCaptureNbl(
    _In_ PNET_BUFFER_LIST NetBufferLists,
    _In_ ULONG Direction,
    _In_ NET_IFINDEX IfIndex
    )
{
    PNET_BUFFER_LIST currentNbl;
    PNET_BUFFER      currentNb;

    if (g_PsBuffer == NULL || NetBufferLists == NULL)
    {
        return;
    }

    for (currentNbl = NetBufferLists;
         currentNbl != NULL;
         currentNbl = NET_BUFFER_LIST_NEXT_NBL(currentNbl))
    {
        for (currentNb = NET_BUFFER_LIST_FIRST_NB(currentNbl);
             currentNb != NULL;
             currentNb = NET_BUFFER_NEXT_NB(currentNb))
        {
            PsCaptureOneNetBuffer(currentNb, Direction, IfIndex);
        }
    }
}

NTSTATUS
PsCaptureRead(
    _Out_writes_bytes_(OutputLength) PVOID OutputBuffer,
    _In_ ULONG OutputLength,
    _Out_ PULONG BytesReturned
    )
{
    PS_BATCH_HDR    batch;
    SIZE_T          sourceOffset;
    ULONG           payloadCapacity;
    ULONG           payloadUsed;
    ULONG           recordCount;
    ULONG64         droppedSinceRead;

    if (BytesReturned == NULL)
    {
        return STATUS_INVALID_PARAMETER;
    }
    *BytesReturned = 0;

    if (OutputBuffer == NULL || OutputLength < PS_BATCH_HDR_SIZE)
    {
        return STATUS_BUFFER_TOO_SMALL;
    }

    payloadCapacity = OutputLength - PS_BATCH_HDR_SIZE;
    sourceOffset = 0;
    payloadUsed = 0;
    recordCount = 0;

    NdisAcquireSpinLock(&g_PsLock);

    /* Copy every complete record that fits the user buffer. */
    while (sourceOffset + PS_RECORD_SIZE <= g_PsWrite)
    {
        PPS_RECORD record = (PPS_RECORD)(g_PsBuffer + sourceOffset);
        SIZE_T totalSize;

        if (record->Magic != PS_RECORD_MAGIC)
        {
            /* Should never happen: stop before parsing garbage. */
            break;
        }

        totalSize = PS_ALIGN_UP(PS_RECORD_SIZE + (SIZE_T)record->CapLength);

        if (sourceOffset + totalSize > g_PsWrite)
        {
            /* Incomplete tail record (cannot happen under the lock). */
            break;
        }

        if ((SIZE_T)payloadUsed + totalSize > payloadCapacity)
        {
            /* User buffer full; leave this and the rest for next read. */
            break;
        }

        NdisMoveMemory(
            (PUCHAR)OutputBuffer + PS_BATCH_HDR_SIZE + payloadUsed,
            g_PsBuffer + sourceOffset,
            totalSize);

        payloadUsed += (ULONG)totalSize;
        sourceOffset += totalSize;
        recordCount++;
    }

    droppedSinceRead = (ULONG64)g_PsDropped;

    /* Consume copied bytes; move any remainder to the front. */
    if (sourceOffset < g_PsWrite)
    {
        NdisMoveMemory(g_PsBuffer,
                      g_PsBuffer + sourceOffset,
                      g_PsWrite - sourceOffset);
        g_PsWrite -= sourceOffset;
    }
    else
    {
        g_PsWrite = 0;
    }

    g_PsDropped = 0;

    NdisReleaseSpinLock(&g_PsLock);

    batch.Magic = PS_BATCH_MAGIC;
    batch.RecordCount = recordCount;
    batch.PayloadBytes = payloadUsed;
    batch.Reserved = 0;
    batch.Dropped = droppedSinceRead;

    NdisMoveMemory(OutputBuffer, &batch, PS_BATCH_HDR_SIZE);

    *BytesReturned = PS_BATCH_HDR_SIZE + payloadUsed;
    return STATUS_SUCCESS;
}

NTSTATUS
PsCaptureStats(
    _Out_writes_bytes_(OutputLength) PVOID OutputBuffer,
    _In_ ULONG OutputLength,
    _Out_ PULONG BytesReturned
    )
{
    PPS_STATS stats;

    if (BytesReturned == NULL)
    {
        return STATUS_INVALID_PARAMETER;
    }
    *BytesReturned = 0;

    if (OutputBuffer == NULL || OutputLength < PS_STATS_SIZE)
    {
        return STATUS_BUFFER_TOO_SMALL;
    }

    stats = (PPS_STATS)OutputBuffer;

    NdisAcquireSpinLock(&g_PsLock);
    stats->Magic = PS_STATS_MAGIC;
    stats->Reserved0 = 0;
    stats->Frames = (ULONG64)g_PsFrames;
    stats->Dropped = (ULONG64)g_PsDropped;
    stats->WriteBytes = (ULONG64)g_PsWrite;
    NdisReleaseSpinLock(&g_PsLock);

    *BytesReturned = PS_STATS_SIZE;
    return STATUS_SUCCESS;
}
