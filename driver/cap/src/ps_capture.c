/*++

ps_capture.c -- bounded spinlock-protected frame ring for PacketSpyCap.

Design notes (first working version):
- Fixed array of PS_RING_CAPACITY records in non-paged pool.
- Producers run at DISPATCH_LEVEL on multiple CPUs; a single NDIS spinlock
  serializes index allocation and the frame copy. Correctness first; the
  lock-held memcpy is acceptable at prototype rates and drops are counted.
- A single user-mode reader drains via IOCTL_PS_CAP_READ.

--*/

#include "precomp.h"
#include "ps_capture.h"

#define PS_RING_CAPACITY 1024u
#define PS_POOL_TAG      'aCSP' /* 'PSCa' */

static NDIS_SPIN_LOCK      PsLock;
static BOOLEAN             PsLockInitialized = FALSE;

static PPS_FRAME_RECORD    PsSlots = NULL;
static ULONG               PsHead  = 0;  /* next write index */
static ULONG               PsTail  = 0;  /* next read index  */
static ULONG               PsCount = 0;

static volatile LONG       PsRunning = 0;

static ULONG64             PsRxFrames   = 0;
static ULONG64             PsTxFrames   = 0;
static ULONG64             PsDropped    = 0;
static ULONG64             PsTotalBytes = 0;

NTSTATUS
PsCaptureInit(
    VOID
    )
{
    if (PsSlots != NULL)
    {
        return STATUS_SUCCESS;
    }

    NdisAllocateSpinLock(&PsLock);
    PsLockInitialized = TRUE;

    PsSlots = (PPS_FRAME_RECORD)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        (SIZE_T)PS_RING_CAPACITY * sizeof(PS_FRAME_RECORD),
        PS_POOL_TAG);

    if (PsSlots == NULL)
    {
        NdisFreeSpinLock(&PsLock);
        PsLockInitialized = FALSE;
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    NdisZeroMemory(PsSlots,
                   (SIZE_T)PS_RING_CAPACITY * sizeof(PS_FRAME_RECORD));

    PsHead = 0;
    PsTail = 0;
    PsCount = 0;
    InterlockedExchange(&PsRunning, 0);
    PsRxFrames = 0;
    PsTxFrames = 0;
    PsDropped = 0;
    PsTotalBytes = 0;

    return STATUS_SUCCESS;
}

VOID
PsCaptureDestroy(
    VOID
    )
{
    /* NDIS has deregistered the filter and no send/receive callbacks run. */
    InterlockedExchange(&PsRunning, 0);

    if (PsSlots != NULL)
    {
        ExFreePoolWithTag(PsSlots, PS_POOL_TAG);
        PsSlots = NULL;
    }

    if (PsLockInitialized)
    {
        NdisFreeSpinLock(&PsLock);
        PsLockInitialized = FALSE;
    }
}

VOID
PsCaptureSetRunning(
    _In_ BOOLEAN On
    )
{
    InterlockedExchange(&PsRunning, On ? 1 : 0);
}

BOOLEAN
PsCaptureIsRunning(
    VOID
    )
{
    return (PsRunning != 0) ? TRUE : FALSE;
}

/*
 * Copy one NET_BUFFER into the next ring slot.
 *
 * The slot's Data area is passed to NdisGetDataBuffer() as its contiguous
 * backing storage, so a fragmented NET_BUFFER is assembled directly into the
 * ring (no large stack scratch buffer, no extra copy for the fragmented case).
 * Must be called at DISPATCH_LEVEL (send/receive indication path).
 */
static
VOID
PsCaptureCopyNb(
    _In_ ULONG Direction,
    _In_ PNET_BUFFER Nb,
    _In_ ULONG CopyLength,
    _In_ ULONG OriginalLength
    )
{
    PVOID Src;

    if (PsSlots == NULL || Nb == NULL || CopyLength == 0)
    {
        return;
    }

    NdisAcquireSpinLock(&PsLock);

    if (PsCount >= PS_RING_CAPACITY)
    {
        PsDropped++;
        NdisReleaseSpinLock(&PsLock);
        return;
    }

    {
        PPS_FRAME_RECORD Rec = &PsSlots[PsHead];

        /*
         * If the buffer is contiguous this returns a pointer into the NBL;
         * otherwise it assembles CopyLength bytes into Rec->Data and returns
         * Rec->Data.
         */
        Src = NdisGetDataBuffer(Nb, CopyLength, Rec->Data, 1, 0);
        if (Src == NULL)
        {
            NdisReleaseSpinLock(&PsLock);
            return;
        }

        if (Src != Rec->Data)
        {
            NdisMoveMemory(Rec->Data, Src, CopyLength);
        }

        Rec->Length = CopyLength;
        Rec->OriginalLength = OriginalLength;
        Rec->Direction = Direction;
        Rec->Reserved = 0;
        KeQuerySystemTime(&Rec->Timestamp);

        PsHead = (PsHead + 1u) % PS_RING_CAPACITY;
        PsCount++;

        if (Direction == PS_DIR_RX)
        {
            PsRxFrames++;
        }
        else
        {
            PsTxFrames++;
        }
        PsTotalBytes += CopyLength;
    }

    NdisReleaseSpinLock(&PsLock);
}

VOID
PsCaptureProcessNblList(
    _In_opt_ PNET_BUFFER_LIST NblList,
    _In_ ULONG Direction
    )
{
    PNET_BUFFER_LIST Nbl;

    if (PsRunning == 0 || PsSlots == NULL || NblList == NULL)
    {
        return;
    }

    for (Nbl = NblList; Nbl != NULL; Nbl = NET_BUFFER_LIST_NEXT_NBL(Nbl))
    {
        PNET_BUFFER Nb;

        for (Nb = NET_BUFFER_LIST_FIRST_NB(Nbl);
             Nb != NULL;
             Nb = NET_BUFFER_NEXT_NB(Nb))
        {
            ULONG DataLength = NET_BUFFER_DATA_LENGTH(Nb);
            ULONG CopyLength;

            if (DataLength == 0)
            {
                continue;
            }

            CopyLength = (DataLength < PS_CAP_MAX_FRAME)
                             ? DataLength
                             : PS_CAP_MAX_FRAME;

            PsCaptureCopyNb(Direction, Nb, CopyLength, DataLength);
        }
    }
}

NTSTATUS
PsCaptureReadFrame(
    _Out_writes_bytes_to_(OutLength, *InfoLength) PVOID OutBuffer,
    _In_ ULONG OutLength,
    _Out_ PULONG InfoLength
    )
{
    NTSTATUS Status = STATUS_SUCCESS;

    *InfoLength = 0;

    if (PsSlots == NULL)
    {
        return STATUS_DEVICE_NOT_READY;
    }

    if (OutBuffer == NULL || OutLength < sizeof(PS_FRAME_RECORD))
    {
        return STATUS_BUFFER_TOO_SMALL;
    }

    NdisAcquireSpinLock(&PsLock);

    if (PsCount > 0)
    {
        PPS_FRAME_RECORD Src = &PsSlots[PsTail];
        ULONG Bytes = FIELD_OFFSET(PS_FRAME_RECORD, Data) + Src->Length;

        NdisMoveMemory(OutBuffer, Src, Bytes);

        PsTail = (PsTail + 1u) % PS_RING_CAPACITY;
        PsCount--;
        *InfoLength = Bytes;
    }

    NdisReleaseSpinLock(&PsLock);

    return Status;
}

VOID
PsCaptureGetStats(
    _Out_ PPS_CAP_STATS Stats
    )
{
    if (Stats == NULL)
    {
        return;
    }

    NdisAcquireSpinLock(&PsLock);

    Stats->RxFrames = PsRxFrames;
    Stats->TxFrames = PsTxFrames;
    Stats->DroppedFrames = PsDropped;
    Stats->TotalBytes = PsTotalBytes;
    Stats->RingCapacity = PS_RING_CAPACITY;
    Stats->RingCount = PsCount;
    Stats->Running = (PsRunning != 0) ? 1u : 0u;

    NdisReleaseSpinLock(&PsLock);
}
