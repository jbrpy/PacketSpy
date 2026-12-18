/*++

ps_ioctl.h -- PacketSpyCap <-> user-mode helper shared definitions.

Pure data / IOCTL contract; includable from both kernel and user mode.

--*/
#ifndef _PS_IOCTL_H_
#define _PS_IOCTL_H_

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#endif

#define PS_CAP_MAX_FRAME     2048u
#define PS_CAP_DEVICE_DOS_W  L"\\\\.\\PacketSpyCap"

/* Function codes 0x800+ to avoid the sample's 0..13. */
#define IOCTL_PS_CAP_START  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_PS_CAP_STOP   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_PS_CAP_READ   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_PS_CAP_STATS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define PS_DIR_RX 0u
#define PS_DIR_TX 1u

#pragma pack(push, 8)

typedef struct _PS_FRAME_RECORD
{
    ULONG          Length;         /* copied bytes in Data (<= PS_CAP_MAX_FRAME) */
    ULONG          OriginalLength; /* full frame length on the wire             */
    ULONG          Direction;      /* PS_DIR_RX / PS_DIR_TX                      */
    ULONG          Reserved;
    LARGE_INTEGER  Timestamp;      /* kernel system time, 100ns since 1601      */
    UCHAR          Data[PS_CAP_MAX_FRAME];
} PS_FRAME_RECORD, *PPS_FRAME_RECORD;

typedef struct _PS_CAP_STATS
{
    ULONG64  RxFrames;
    ULONG64  TxFrames;
    ULONG64  DroppedFrames;
    ULONG64  TotalBytes;
    ULONG    RingCapacity;
    ULONG    RingCount;
    ULONG    Running;
} PS_CAP_STATS, *PPS_CAP_STATS;

#pragma pack(pop)

#endif /* _PS_IOCTL_H_ */
