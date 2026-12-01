/*
 * ddtest.sys - Daredevil's benign Kingpin test driver (KP-KILL-DRIVER).
 *
 * A non-PnP KMDF driver that does nothing except log when it loads and unloads. It creates no
 * device object, exposes no IOCTLs and touches no memory it does not own, so loading it gives
 * nobody any capability. It exists only so a lab VM produces a real driver-load event (Sysmon
 * 6, MDE DriverLoad, System 7045) whose hash is on a *test copy* of the blocklist (DD-007).
 *
 * Never sign it with a production certificate. Build and test-signing steps: ../README.md.
 * Licensed under the Apache License 2.0, see the repository LICENSE.
 */
#include <ntddk.h>
#include <wdf.h>

DRIVER_INITIALIZE DriverEntry;
EVT_WDF_DRIVER_UNLOAD DdTestEvtDriverUnload;

NTSTATUS
DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    WDF_DRIVER_CONFIG config;
    NTSTATUS status;

    /* No EvtDriverDeviceAdd: this is a non-PnP driver started with `sc.exe start`. */
    WDF_DRIVER_CONFIG_INIT(&config, WDF_NO_EVENT_CALLBACK);
    config.DriverInitFlags |= WdfDriverInitNonPnpDriver;
    config.EvtDriverUnload = DdTestEvtDriverUnload;

    status = WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &config,
                             WDF_NO_HANDLE);
    if (NT_SUCCESS(status)) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
                   "ddtest: loaded (Daredevil benign test driver)\n"));
    }
    return status;
}

VOID
DdTestEvtDriverUnload(_In_ WDFDRIVER Driver)
{
    UNREFERENCED_PARAMETER(Driver);
    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, "ddtest: unloaded\n"));
}
