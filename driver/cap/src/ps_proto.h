/*
 * ps_proto.h -- PacketSpyCap kernel<->user protocol (shared, pure C).
 *
 * The driver returns a PS_BATCH_HDR followed by tightly packed PS_RECORD
 * entries; each record is followed by CapLength bytes of Ethernet frame.
 * Records are 8-byte aligned. This header is also consumed by the
 * user-mode helper (pscap-dump.exe), so do not depend on NDIS here.
 */
#ifndef PS_PROTO_H
#define PS_PROTO_H

#if !defined(_KERNEL_MODE)
#include <windows.h>
#endif

/* FILE_DEVICE_PHYSICAL_NETCARD = 0x17 */
#define PS_FILE_DEVICE_TYPE     0x00000017u

/* METHOD_BUFFERED = 0, FILE_ANY_ACCESS = 0 */
#define PS_IOCTL_GET_FRAMES     CTL_CODE(PS_FILE_DEVICE_TYPE, 0x800, 0, 0)
#define PS_IOCTL_GET_STATS      CTL_CODE(PS_FILE_DEVICE_TYPE, 0x801, 0, 0)

#define PS_RECORD_MAGIC         0x31465350u  /* bytes: 'P','S','F','1' */
#define PS_BATCH_MAGIC          0x31425350u  /* bytes: 'P','S','B','1' */
#define PS_STATS_MAGIC          0x31535350u  /* bytes: 'P','S','S','1' */

#define PS_DIR_RX               0u
#define PS_DIR_TX               1u

/* All fields naturally aligned; sizeof == 32 on x64/x86. */
typedef struct _PS_RECORD
{
    ULONG   Magic;
    ULONG   Direction;      /* PS_DIR_* */
    ULONG   IfIndex;        /* NET_IFINDEX of the adapter */
    ULONG   OrigLength;     /* original frame length on the wire */
    ULONG   CapLength;      /* bytes actually copied (<= OrigLength) */
    ULONG   Reserved;
    ULONG64 Time100ns;      /* system time, 100ns ticks since 1601-01-01 UTC */
} PS_RECORD, *PPS_RECORD;

#define PS_RECORD_SIZE          32u

typedef struct _PS_BATCH_HDR
{
    ULONG   Magic;          /* PS_BATCH_MAGIC */
    ULONG   RecordCount;
    ULONG   PayloadBytes;   /* bytes of records following this header */
    ULONG   Reserved;
    ULONG64 Dropped;        /* frames dropped since the previous read */
} PS_BATCH_HDR, *PPS_BATCH_HDR;

#define PS_BATCH_HDR_SIZE       24u

typedef struct _PS_STATS
{
    ULONG   Magic;          /* PS_STATS_MAGIC */
    ULONG   Reserved0;
    ULONG64 Frames;         /* frames captured since driver start */
    ULONG64 Dropped;        /* frames dropped due to full buffer / errors */
    ULONG64 WriteBytes;     /* payload bytes currently buffered */
} PS_STATS, *PPS_STATS;

#define PS_STATS_SIZE           32u

/* 100ns ticks between 1601-01-01 and 1970-01-01 */
#define PS_EPOCH_DIFF_100NS     116444736000000000ULL

#endif /* PS_PROTO_H */
