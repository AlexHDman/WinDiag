# DEXP all-in-one — component store verified clean after Windows Update repair reinstall

**EXPC / WinDiag field report 002 · 1–2 December 2026 · Windows 11 26H2, build 26300.10075**

The DEXP component store still required repair immediately after DISM reported a successful repair on 1 December. The technician then performed a repair reinstall through Windows Update. On 2 December a fresh scan found no component-store corruption on the same OS build.

## Diagnostic timeline

Times are local to the device. The 2 December WinDiag 1.29 export includes both the previous evening's repair history and the morning's native command output.

| Date and time | Evidence | Result |
| --- | --- | --- |
| 1 Dec, 22:43 | Initial snapshot | Build `26300.10075`. The installed-update inventory listed `KB5132057`, `KB5132056` and `KB5137006` dated 20 November. SFC and DISM were skipped in this snapshot. |
| 1 Dec, 23:13:45 | DISM repair output and archived `repair-CBS.log` | RestoreHealth reported success. CBS recorded 2,404 corruption detections and 2,404 repairs, operation result `0x0`. |
| 1 Dec, 23:16:33 | Immediate ScanHealth output and archived `verify-CBS.log` | DISM reported that the store was repairable. CBS counted 369 detections in this scan; examples include the component-store entries for `RemoteAppLifetimeManager.exe` and `ci.dll`. This was a detection-only pass. |
| 2 Dec, 10:26:09 | `sfc /verifyonly` | No integrity violations reported; exit code 0. |
| 2 Dec, 10:28:56 | `DISM /Online /Cleanup-Image /ScanHealth /NoRestart /English` | Native output: **“No component store corruption detected.”** Exit code 0. |
| 2 Dec, 10:30:48 | Read-only `chkdsk C:` | No file-system problems reported; exit code 0. |

## Outcome and limits

The post-reinstall snapshot still identifies build `26300.10075` and records two pending-restart markers, `CBS RebootPending` and `PendingFileRenameOperations`. The clean result applies to the morning scan.

The DEXP logs establish the pre-reinstall corruption and post-reinstall recovery. The captured RestoreHealth run returned success; the error `0x800f0915` belongs to the [Lenovo case](001-lenovo-dism-0x800f0915.md). No scan predating the November update is available to establish what caused the DEXP corruption.

[003 · MSI Z890 — DDR5 speed reporting after a BIOS update](003-msi-ddr5-speed.md)
