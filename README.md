![WinDiag — диагностика Windows и оборудования](assets/windiag-banner.jpg)

# WinDiag

Портативная диагностика, ремонт и обслуживание Windows 10 / 11 x64 от EXPC. В версии 1.50 ход проверки и ремонта виден прямо в таблице этапов. Ремонт запускает пользователь.

Portable diagnostics, repair and maintenance for Windows 10 / 11 x64 by EXPC. Version 1.50 shows progress in the diagnostic stage list. Repairs are user-initiated.

**[WinDiag 1.50 Production](https://github.com/AlexHDman/WinDiag/releases/tag/v1.50)** · **[Скачать / Download WinDiag.exe](https://github.com/AlexHDman/WinDiag/releases/download/v1.50/WinDiag.exe)** · [SHA-256](https://github.com/AlexHDman/WinDiag/releases/download/v1.50/WinDiag.exe.sha256) · [Изменения / Changelog](CHANGELOG.md)

Сравните SHA-256 с контрольной суммой перед запуском. Для работы нужны права администратора и профиль владельца. При первом запуске следуйте подсказкам окна входа. При обновлении сохраните профиль и предыдущий EXE.

Compare the SHA-256 hash with the checksum before running the file. Administrator privileges and an owner profile are required. Follow the sign-in prompts on first use. Keep your profile and previous executable when upgrading.

```powershell
Get-FileHash .\WinDiag.exe -Algorithm SHA256
```

**Ручная проверка обновления ожидается.** 1 332 теста Rust прошли, 56 пропущены по умолчанию. [Результаты и ограничения](docs/releases/v1.50.md).

**Manual updater acceptance is pending.** 1,332 Rust tests passed and 56 were skipped by default. [Results and limitations](docs/releases/v1.50.md).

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

## Возможности 1.50 · Features

| Раздел · Tab | РУС | EN |
|---|---|---|
| Диагностика · Diagnostics | Паспорт системы, драйверы, события и ZIP с AI.md и Evidence.json. В A9 видны текущая команда, ход и время. | System inventory, drivers, events and a ZIP with AI.md and Evidence.json. A9 shows the command, progress and elapsed time. |
| Оборудование · Hardware | Датчики PowerLab, SMART и NVMe, история накопителей, условия запуска теста SSD и анализ дампов IntelliBSOD. | PowerLab sensors, SMART and NVMe readings, drive history, SSD test eligibility and IntelliBSOD dump analysis. |
| Ремонт · Repair | DISM, SFC, CHKDSK с выбором тома и восстановление Windows Update. Сведения об операции и история доступны в центре ремонта. | DISM, SFC, CHKDSK on a selected volume and Windows Update repair. The repair center shows operation details and history. |
| Обслуживание · Maintenance | Поиск и предварительный просмотр объектов очистки, выбор действий и журнал. | Scan and preview cleanup candidates, select operations and review the journal. |

## Проверка обновлений · Checking for updates

Откройте «О программе» и запустите проверку. WinDiag сравнит версии и предложит ссылку на страницу выпуска или на EXE. Замена файла выполняется вручную.

Open **About** and check for updates. WinDiag compares versions and offers a link to the release or the executable. Replace the file manually.

## Сборка · Build

Для сборки на Windows нужны Rust с целью `x86_64-pc-windows-msvc`, MSVC и Windows SDK. По умолчанию используется профиль Production.

Building on Windows requires Rust targeting `x86_64-pc-windows-msvc`, MSVC and the Windows SDK. The default profile is Production.

```powershell
cargo test --locked
cargo build --release --locked --bin win_state_diag
```

Готовый переносимый файл распространяется как `WinDiag.exe`. Сборка из исходников получит собственный Build ID.

The portable executable is distributed as `WinDiag.exe`. A local source build gets its own Build ID.

## История · History

[CHANGELOG](CHANGELOG.md) · [WinDiag 1.12](https://github.com/AlexHDman/WinDiag/tree/release/v1.12) · [WinStateDiag v1.2.11](https://github.com/AlexHDman/WinDiag/tree/v1.2.11) · [Документация WinStateDiag v1.1](https://github.com/AlexHDman/WinDiag/blob/6b06c5a1cd1f395ff19a2491f5d32af1a8e413ea/README.md#winstatediag-v11--документация-основной-ветки)
