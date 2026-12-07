# MSI PRO Z890-P WIFI — Windows reported 7667 MT/s for a DDR5-8400 kit

**EXPC / WinDiag field report 003 · 7 December 2026 · Windows 11 Pro · Resolved**

After a CPU replacement, Task Manager and WinDiag showed **7667 MT/s** for both memory modules. CPU-Z and AIDA64 reported a memory clock near 4217 MHz. After the BIOS update from **1.AE0 to 1.AF0**, Task Manager and both Windows memory fields returned to **8400 MT/s**. The cause of the discrepancy remains unconfirmed.

## Before and after the BIOS update

| Observation | Before · 1.AE0 | After · 1.AF0 |
|---|---:|---:|
| Firmware date | 24 Jun 2026 | 16 Oct 2026 |
| CPU | Core Ultra 7 270K Plus | Core Ultra 7 270K Plus |
| Task Manager | 7667 MT/s | **8400 MT/s** |
| WMI `Speed` on both DIMMs | 7667 | **8400** |
| WMI `ConfiguredClockSpeed` on both DIMMs | 7667 | **8400** |
| WinDiag 1.41 | 7667 MT/s | Not checked |
| CPU-Z 2.17.0, Memory | 4216.7 MHz | Not checked |
| AIDA64 Extreme 8.40.8544 Beta, Overclock | 4217.0 MHz | Not checked |

The system used an MSI PRO Z890-P WIFI (MS-7E34) and two 24 GB Kingbank DDR5 modules with SK hynix chips in DIMMA2 and DIMMB2. Archived module identifiers matched across the CPU replacement. The SPD data showed a DDR5-4800 base profile and DDR5-8400 XMP 3.0 and EXPO profiles at 38-52-52-136 and 1.50 V.

## When did the reading change?

Archived EXPC Benchmark and WinDiag reports narrow the change to 14–18 September. Each row shows a recorded reading. A dash means the build was unavailable for that observation.

| Date in 2026 | Core Ultra 7 | Windows build | Reported MT/s |
|---|---|---|---:|
| 5 Aug | 265KF | 26200 | 8400 |
| 14 Sep | 265KF | — | 8400 |
| 18 Sep | 270K Plus | — | 7667 |
| 22 Sep | 270K Plus | 26200 | 7667 |
| 30 Sep | 270K Plus | 26300 | 7667 |
| 5 Oct | 270K Plus | 26300.9550 | 7667 |
| 23 Oct | 270K Plus | 26300.9711 | 7667 |
| 9 Nov | 270K Plus | 26300.9818 | 7667 |
| 4 Dec | 270K Plus | 26300.9974 | 7667 |
| 7 Dec, before update | 270K Plus | 26300.9974 | 7667 |
| 7 Dec, after update | 270K Plus | — | 8400 |

The 22 September result places the discrepancy on build 26200, before the transition to 26300. The August and September records show the same board, BIOS 1.AE0 and memory modules. The change coincided with the CPU replacement. The records do not isolate the CPU as the cause.

## Reconciling the readings

CPU-Z reported a 2108.6 MHz memory controller clock, 38-52-52-136 timings, tRFC 671 and a 2T command rate. Doubling the reported DRAM clocks gives 8433.4 MT/s in CPU-Z and 8434 MT/s in AIDA64. The SPD profile alone cannot establish the active rate.

The utilities disagreed on the reference clock. CPU-Z showed 100 MHz and a 5400 MHz CPU clock. AIDA64 showed 110 MHz and 5940.4 MHz. Applying the DRAM ratio reported by AIDA64 reproduces both readings after rounding.

| Reference clock | Calculation | DDR rate |
|---|---|---:|
| 100 MHz | 100 × 38.333 × 2 | 7667 MT/s |
| 110 MHz | 110 × 38.333 × 2 | 8433 MT/s |

This arithmetic suggests a reference-clock interpretation worth testing. It does not prove a 10% CPU overclock or identify which component produced the discrepancy.

## Intervention and verification

On 7 December the operator updated the BIOS through MSI Center. The following read-only checks confirmed the firmware version and both DIMM readings.

```powershell
Get-CimInstance Win32_BIOS | Select-Object SMBIOSBIOSVersion, ReleaseDate
Get-CimInstance Win32_PhysicalMemory |
    Format-Table DeviceLocator, Speed, ConfiguredClockSpeed -AutoSize
```

```text
DeviceLocator Speed ConfiguredClockSpeed
------------- ----- --------------------
DIMMA2         8400                 8400
DIMMB2         8400                 8400
```

Task Manager also showed 8400 MT/s. [MSI's release notes](https://www.msi.com/Motherboard/PRO-Z890-P-WIFI/support) for 7E34v1AF0 list a POST A2 hang fix and debug LED changes. They do not identify a memory reporting fix. Firmware reporting, changed settings and memory retraining remain possible explanations. No raw SMBIOS comparison, post-update DRAM clock or matched performance benchmark was captured. The verified outcome is the restored Windows reading.

## Implications for WinDiag

- Label the source of each value. Keep JEDEC and XMP/EXPO profiles separate from firmware-reported values and runtime clocks.
- Preserve both [Win32_PhysicalMemory](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-physicalmemory) fields per slot. Microsoft maps the configured speed to [SMBIOS Type 17](https://www.dmtf.org/standards/smbios). Matching Windows readings can share a source.
- When available, record the DRAM clock, controller clock and gear mode with their provenance in the UI, AI.md, HTML and ZIP reports. Flag discrepancies for review without applying a fixed multiplier or diagnosing a faulty DIMM.
- For a repeat case, capture raw Type 17 values, firmware settings and runtime clocks before and after the intervention.

[Intel specifications for the 270K Plus](https://www.intel.com/content/www/us/en/products/sku/245692/intel-core-ultra-7-processor-270k-plus-36m-cache-up-to-5-50-ghz/specifications.html) list up to DDR5-7200. The 8400 MT/s value here belongs to the kit's overclocking profile. [Microsoft's Task Manager advisory](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/task-manager-display-incorrect-memory-info) concerns Windows Server and does not establish a Windows 11 bug in this case.

[All field reports](../../README.md#field-reports--практика-диагностики) · [001 · Lenovo](001-lenovo-dism-0x800f0915.md) · [002 · DEXP](002-dexp-component-store.md)
