![WinDiag — диагностика Windows и оборудования](assets/windiag-banner.jpg)

# WinDiag

Портативный центр диагностики и обслуживания Windows 10 / 11 x64 от EXPC. В доступной для скачивания версии 1.27 три вкладки объединяют диагностику системы, проверку оборудования и ремонт по явному действию пользователя.

**[WinDiag 1.27 · скачать WinDiag.exe и SHA256](https://github.com/AlexHDman/WinDiag/releases/tag/v1.27)** · предварительный выпуск, LIVE PENDING.

## Исходный код 1.44 · Source code 1.44

В `main` находятся актуальные исходники WinDiag 1.44. Четыре вкладки объединяют диагностику Windows, проверку оборудования, ремонт по команде пользователя и обслуживание. IntelliBSOD проверяет доступность Microsoft CDB. Подробности в [журнале изменений](CHANGELOG.md).

The `main` branch contains the current WinDiag 1.44 sources. Four tabs cover Windows diagnostics, hardware, user-initiated repair, and maintenance. IntelliBSOD checks Microsoft CDB availability. See the [changelog](CHANGELOG.md).

## WinDiag 1.31 · EXPC Satin

Предпросмотр локальной сборки. Нажми на миниатюру, чтобы открыть снимок в полном размере.

Preview build · Click a thumbnail to view the full screenshot.

<table>
<tr><th colspan="4">RU</th></tr>
<tr>
<td align="center" width="25%"><a href="https://raw.githubusercontent.com/AlexHDman/WinDiag/main/assets/screenshots/v1.31/ru-diagnostics.webp"><img src="assets/screenshots/v1.31/ru-diagnostics-thumb.webp" width="210" alt="Диагностика · RU"></a><br><strong>Диагностика</strong></td>
<td align="center" width="25%"><a href="https://raw.githubusercontent.com/AlexHDman/WinDiag/main/assets/screenshots/v1.31/ru-hardware.webp"><img src="assets/screenshots/v1.31/ru-hardware-thumb.webp" width="210" alt="Оборудование · RU"></a><br><strong>Оборудование</strong></td>
<td align="center" width="25%"><a href="https://raw.githubusercontent.com/AlexHDman/WinDiag/main/assets/screenshots/v1.31/ru-repair.webp"><img src="assets/screenshots/v1.31/ru-repair-thumb.webp" width="210" alt="Ремонт · RU"></a><br><strong>Ремонт</strong></td>
<td align="center" width="25%"><a href="https://raw.githubusercontent.com/AlexHDman/WinDiag/main/assets/screenshots/v1.31/ru-maintenance.webp"><img src="assets/screenshots/v1.31/ru-maintenance-thumb.webp" width="210" alt="Обслуживание · RU"></a><br><strong>Обслуживание</strong></td>
</tr>
<tr><th colspan="4">EN</th></tr>
<tr>
<td align="center" width="25%"><a href="https://raw.githubusercontent.com/AlexHDman/WinDiag/main/assets/screenshots/v1.31/en-diagnostics.webp"><img src="assets/screenshots/v1.31/en-diagnostics-thumb.webp" width="210" alt="Diagnostics · EN"></a><br><strong>Diagnostics</strong></td>
<td align="center" width="25%"><a href="https://raw.githubusercontent.com/AlexHDman/WinDiag/main/assets/screenshots/v1.31/en-hardware.webp"><img src="assets/screenshots/v1.31/en-hardware-thumb.webp" width="210" alt="Hardware · EN"></a><br><strong>Hardware</strong></td>
<td align="center" width="25%"><a href="https://raw.githubusercontent.com/AlexHDman/WinDiag/main/assets/screenshots/v1.31/en-repair.webp"><img src="assets/screenshots/v1.31/en-repair-thumb.webp" width="210" alt="Repair · EN"></a><br><strong>Repair</strong></td>
<td align="center" width="25%"><a href="https://raw.githubusercontent.com/AlexHDman/WinDiag/main/assets/screenshots/v1.31/en-maintenance.webp"><img src="assets/screenshots/v1.31/en-maintenance-thumb.webp" width="210" alt="Maintenance · EN"></a><br><strong>Maintenance</strong></td>
</tr>
</table>

[Задать вопрос о WinDiag · Ask a question](https://github.com/AlexHDman/WinDiag/issues/new)

## Field Reports · Практика диагностики

- [001 · Lenovo — DISM 0x800f0915 и отсутствующие файлы OOBE](docs/field-reports/001-lenovo-dism-0x800f0915.md)
- [002 · DEXP — восстановление Windows 11 26H2 на сборке 26300.10075](docs/field-reports/002-dexp-component-store.md)
- [003 · MSI Z890 — показания DDR5 вернулись с 7667 до 8400 МТ/с после обновления BIOS](docs/field-reports/003-msi-ddr5-speed.md)

## Возможности 1.27

- **Диагностика** — паспорт ПК, проверка драйверов, журнал и ZIP-отчёт. В A9 номер и название этапа желтеют, когда его выполнение фактически началось. Подсветка завершённых этапов сохраняется до нового запуска. Пропуски и ошибки видны в колонке результата.
- **Оборудование** — датчики PowerLab, SMART/NVMe, тест SSD и анализ дампов Windows.
- **Ремонт** — обслуживание Windows и портативные утилиты. В C1 можно сразу запустить проверку или исправление DISM/SFC. «Проверка диска…» открывает выбор локального тома NTFS для CHKDSK. В C2 для ремонта Windows Update выбери операцию, затем подтверди её в C6. Там же отображается ход выполнения. C7 хранит итог и журнал.

Чтобы начать ремонт, пользователь явно выбирает команду. Для входов C1 и C2 достаточно открыть вкладку «Ремонт».

## Сборка

Используй Rust с целью `x86_64-pc-windows-msvc`, инструменты MSVC и SDK Windows.

```powershell
cargo test --locked
cargo build --release --locked --bin win_state_diag
```

Готовый portable состоит из одного файла `WinDiag.exe`. Пакет с проверкой версии и хеша формирует [scripts/make_release.ps1](scripts/make_release.ps1).

## История

[CHANGELOG](CHANGELOG.md) · [WinDiag 1.12](https://github.com/AlexHDman/WinDiag/tree/release/v1.12) · [WinStateDiag v1.2.11](https://github.com/AlexHDman/WinDiag/tree/v1.2.11) · [Документация WinStateDiag v1.1](https://github.com/AlexHDman/WinDiag/blob/6b06c5a1cd1f395ff19a2491f5d32af1a8e413ea/README.md#winstatediag-v11--документация-основной-ветки)
