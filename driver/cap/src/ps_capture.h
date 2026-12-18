/*++

ps_capture.h -- kernel frame ring buffer and NBL copy hooks.

--*/
#ifndef _PS_CAPTURE_H_
#define _PS_CAPTURE_H_

#include <ndis.h>
#include "ps_ioctl.h"

NTSTATUS PsCaptureInit(VOID);
VOID     PsCaptureDestroy(VOID);

VOID     PsCaptureSetRunning(_In_ BOOLEAN On);
BOOLEAN  PsCaptureIsRunning(VOID);

/* Called from the LWF send/receive paths. Read-only: never modifies or
   completes the original NET_BUFFER_LIST. */
VOID     PsCaptureProcessNblList(_In_opt_ PNET_BUFFER_LIST NblList,
                                 _In_ ULONG Direction);

/* Called from the IOCTL read handler (PASSIVE_LEVEL). When no frame is
   queued, returns STATUS_SUCCESS with *InfoLength = 0. */
NTSTATUS PsCaptureReadFrame(_Out_writes_bytes_to_(OutLength, *InfoLength) PVOID OutBuffer,
                            _In_ ULONG OutLength,
                            _Out_ PULONG InfoLength);

VOID     PsCaptureGetStats(_Out_ PPS_CAP_STATS Stats);

#endif /* _PS_CAPTURE_H_ */
