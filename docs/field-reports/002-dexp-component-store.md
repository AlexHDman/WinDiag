# DEXP all-in-one — reported component-store repair issue on build 26300.10075

**EXPC / WinDiag field report 002 · Observed 1 December 2026 · Windows 11 26H2 · Awaiting post-repair scan**

The technician reported a component-store repair symptom similar to the [Lenovo case](001-lenovo-dism-0x800f0915.md) and started a repair reinstall through Windows Update. The DEXP diagnostic snapshot independently establishes the installed build and update history. Confirmation of the exact DISM error and affected files is pending.

## Diagnostic evidence

| Source | Recorded on the DEXP |
| --- | --- |
| WinDiag 1.29 system summary, 1 December at 22:43 | Windows build `26300.10075` |
| Installed-update inventory | `KB5132057`, `KB5132056` and `KB5137006` are listed with installation date 20 November 2026. |
| WinSxS reliability report | SFC and DISM were skipped in this capture. No CBS or DISM logs were available to the collector. |

The snapshot contains no scan result from before or after the updates. The Lenovo error code and OOBE file list therefore cannot be assigned to this device from the available evidence.

## Repair outcome

Pending. After the repair reinstall and restart, record the build and the final line from `DISM /Online /Cleanup-Image /ScanHealth`. If the store is still reported as repairable, capture the corresponding CBS session to identify the affected components.
