/*++

packetspy-reader.c -- user-mode bridge for PacketSpyCap.

Opens \\.\PacketSpyCap, starts capture, drains frames via IOCTL and writes a
standard little-endian pcap stream (LINKTYPE_ETHERNET) to stdout. All logs go
to stderr so stdout stays a clean binary stream.

Build: build-reader.bat  (static CRT, x64)

--*/

#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include "../src/ps_ioctl.h"

#define PS_PCAP_SNAPLEN 65535u
#define PS_FLUSH_EVERY  1u   /* flush each packet for real-time UI */

static HANDLE g_Device = INVALID_HANDLE_VALUE;

static
void
PcapWriteGlobalHeader(
    void
    )
{
    unsigned char hdr[24] = {0};
    uint32_t magic = 0xA1B2C3D4u;
    uint16_t vmaj = 2, vmin = 4;
    int32_t  zone = 0;
    uint32_t sigfigs = 0, snap = PS_PCAP_SNAPLEN, linktype = 1; /* Ethernet */

    memcpy(hdr + 0,  &magic,    4);
    memcpy(hdr + 4,  &vmaj,     2);
    memcpy(hdr + 6,  &vmin,     2);
    memcpy(hdr + 8,  &zone,     4);
    memcpy(hdr + 12, &sigfigs,  4);
    memcpy(hdr + 16, &snap,     4);
    memcpy(hdr + 20, &linktype, 4);

    fwrite(hdr, 1, sizeof(hdr), stdout);
}

static
void
FileTimeToUnixSecUsec(
    const LARGE_INTEGER* KernelTime,
    uint32_t* Sec,
    uint32_t* Usec
    )
{
    ULONG64 t;
    ULONG64 unix100ns;
    const ULONG64 EPOCH_DIFF = 116444736000000000ULL; /* 1601->1970 in 100ns */

    if (KernelTime->QuadPart > (LONGLONG)EPOCH_DIFF)
    {
        t = (ULONG64)KernelTime->QuadPart - EPOCH_DIFF;
    }
    else
    {
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        t = ((ULONG64)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
        if (t > EPOCH_DIFF) t -= EPOCH_DIFF;
    }

    unix100ns = t;
    *Sec  = (uint32_t)(unix100ns / 10000000ULL);
    *Usec = (uint32_t)((unix100ns / 10ULL) % 1000000ULL);
}

static
BOOL WINAPI
CtrlHandler(
    DWORD Type
    )
{
    DWORD returned = 0;
    (void)Type;
    if (g_Device != INVALID_HANDLE_VALUE)
    {
        DeviceIoControl(g_Device, IOCTL_PS_CAP_STOP,
                        NULL, 0, NULL, 0, &returned, NULL);
    }
    return FALSE; /* let default termination proceed */
}

int
main(
    void
    )
{
    PS_FRAME_RECORD* frame;
    DWORD returned = 0;
    int idleLoops = 0;

    g_Device = CreateFileW(PS_CAP_DEVICE_DOS_W,
                           GENERIC_READ | GENERIC_WRITE,
                           0,
                           NULL,
                           OPEN_EXISTING,
                           0,
                           NULL);
    if (g_Device == INVALID_HANDLE_VALUE)
    {
        fprintf(stderr,
                "[reader] cannot open %ls (GLE=%lu). Is PacketSpyCap loaded?\n",
                PS_CAP_DEVICE_DOS_W, GetLastError());
        return 2;
    }

    SetConsoleCtrlHandler(CtrlHandler, TRUE);

    if (!DeviceIoControl(g_Device, IOCTL_PS_CAP_START,
                         NULL, 0, NULL, 0, &returned, NULL))
    {
        fprintf(stderr, "[reader] IOCTL START failed (GLE=%lu)\n",
                GetLastError());
        CloseHandle(g_Device);
        return 3;
    }

    PcapWriteGlobalHeader();

    frame = (PS_FRAME_RECORD*)malloc(sizeof(PS_FRAME_RECORD));
    if (frame == NULL)
    {
        CloseHandle(g_Device);
        return 4;
    }

    for (;;)
    {
        BOOL ok = DeviceIoControl(g_Device, IOCTL_PS_CAP_READ,
                                  NULL, 0,
                                  frame, (DWORD)sizeof(*frame),
                                  &returned, NULL);

        if (!ok)
        {
            Sleep(8);
            continue;
        }

        if (returned >= offsetof(PS_FRAME_RECORD, Data) + 1 &&
            frame->Length > 0)
        {
            unsigned char pktHdr[16] = {0};
            uint32_t sec, usec;
            uint32_t incl = frame->Length;
            uint32_t orig = frame->OriginalLength;

            FileTimeToUnixSecUsec(&frame->Timestamp, &sec, &usec);

            memcpy(pktHdr + 0, &sec,  4);
            memcpy(pktHdr + 4, &usec, 4);
            memcpy(pktHdr + 8, &incl, 4);
            memcpy(pktHdr + 12, &orig, 4);

            if (fwrite(pktHdr, 1, sizeof(pktHdr), stdout) != sizeof(pktHdr) ||
                fwrite(frame->Data, 1, incl, stdout) != incl)
            {
                /* Parent closed the pipe. */
                break;
            }

#if PS_FLUSH_EVERY
            fflush(stdout);
#endif
            idleLoops = 0;
        }
        else
        {
            /* No frame: back off briefly to avoid burning a core. */
            if (++idleLoops > 4)
            {
                Sleep(6);
            }
        }
    }

    free(frame);

    {
        DWORD dummy = 0;
        DeviceIoControl(g_Device, IOCTL_PS_CAP_STOP,
                        NULL, 0, NULL, 0, &dummy, NULL);
    }
    CloseHandle(g_Device);
    return 0;
}
