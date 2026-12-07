# Lenovo — online DISM repair fails with 0x800f0915

**EXPC / WinDiag field report 001 · Observed 1 December 2026 · Windows 11 · Open**

On the Lenovo PC, `DISM /Online /Cleanup-Image /RestoreHealth` reached 100% and returned `0x800f0915` (`CBS_E_REPAIR_CONTENT_MISSING`). CBS identified missing localized Windows setup resources. Whether a particular update introduced the missing files remains an open question.

## Diagnostic evidence

The CBS extract records `Package_for_RollupFix` version `26100.10075.1.25` and servicing component version `10.0.26100.10068`. These are package and component versions. At 13:15:21 CBS recorded `Repr: Add missing payload` for multiple languages in `amd64_userexperience-oobe` version `10.0.26100.1591`. One example is:

```text
OOBE\webapps\guidedsetup\network\area-content\it-IT\area-content.local.json
```

The command result establishes that online repair could not obtain all required content. The extract identifies files requested during the repair. It does not establish which file ultimately blocked completion or when it went missing.

## Repair outcome

A repair reinstall through Windows Update was started. A post-restart `DISM /Online /Cleanup-Image /ScanHealth` result and a pre-update baseline are unavailable.

[Related Microsoft Q&A report](https://learn.microsoft.com/en-us/answers/questions/6067996/dism-unable-to-fix-corrupt-component-store-after-i) · [Companion DEXP observation](002-dexp-component-store.md)

[003 · MSI Z890 — DDR5 speed reporting after a BIOS update](003-msi-ddr5-speed.md)
