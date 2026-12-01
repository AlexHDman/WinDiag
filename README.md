![WinDiag — диагностика Windows и оборудования](assets/windiag-banner.jpg)

# WinDiag

Портативный центр диагностики и обслуживания Windows 10 / 11 x64 от EXPC. Три вкладки объединяют диагностику системы, проверку оборудования и ремонт по явному действию пользователя.

**[WinDiag 1.27 · скачать WinDiag.exe и SHA256](https://github.com/AlexHDman/WinStateDiag/releases/tag/v1.27)** · предварительный выпуск, LIVE PENDING.

## Field Reports · Практика диагностики

- [001 · Lenovo — DISM 0x800f0915 и отсутствующие файлы OOBE](docs/field-reports/001-lenovo-dism-0x800f0915.md)
- [002 · DEXP — восстановление Windows 11 26H2 на сборке 26300.10075](docs/field-reports/002-dexp-component-store.md)

## Интерфейс 1.26

Нажми на миниатюру, чтобы открыть полноразмерный снимок.

<table>
<tr><th colspan="3">РУС</th></tr>
<tr>
<td align="center"><a href="https://raw.githubusercontent.com/AlexHDman/WinStateDiag/main/assets/screenshots/v1.26/ru-diagnostics.jpg"><img src="assets/screenshots/v1.26/ru-diagnostics-thumb.jpg" width="210" alt="Диагностика · RU"></a><br><a href="https://raw.githubusercontent.com/AlexHDman/WinStateDiag/main/assets/screenshots/v1.26/ru-diagnostics.jpg">Диагностика</a></td>
<td align="center"><a href="https://raw.githubusercontent.com/AlexHDman/WinStateDiag/main/assets/screenshots/v1.26/ru-hardware.jpg"><img src="assets/screenshots/v1.26/ru-hardware-thumb.jpg" width="210" alt="Оборудование · RU"></a><br><a href="https://raw.githubusercontent.com/AlexHDman/WinStateDiag/main/assets/screenshots/v1.26/ru-hardware.jpg">Оборудование</a></td>
<td align="center"><a href="https://raw.githubusercontent.com/AlexHDman/WinStateDiag/main/assets/screenshots/v1.26/ru-repair.jpg"><img src="assets/screenshots/v1.26/ru-repair-thumb.jpg" width="210" alt="Ремонт · RU"></a><br><a href="https://raw.githubusercontent.com/AlexHDman/WinStateDiag/main/assets/screenshots/v1.26/ru-repair.jpg">Ремонт</a></td>
</tr>
<tr><th colspan="3">EN</th></tr>
<tr>
<td align="center"><a href="https://raw.githubusercontent.com/AlexHDman/WinStateDiag/main/assets/screenshots/v1.26/en-diagnostics.jpg"><img src="assets/screenshots/v1.26/en-diagnostics-thumb.jpg" width="210" alt="Diagnostics · EN"></a><br><a href="https://raw.githubusercontent.com/AlexHDman/WinStateDiag/main/assets/screenshots/v1.26/en-diagnostics.jpg">Diagnostics</a></td>
<td align="center"><a href="https://raw.githubusercontent.com/AlexHDman/WinStateDiag/main/assets/screenshots/v1.26/en-hardware.jpg"><img src="assets/screenshots/v1.26/en-hardware-thumb.jpg" width="210" alt="Hardware · EN"></a><br><a href="https://raw.githubusercontent.com/AlexHDman/WinStateDiag/main/assets/screenshots/v1.26/en-hardware.jpg">Hardware</a></td>
<td align="center"><a href="https://raw.githubusercontent.com/AlexHDman/WinStateDiag/main/assets/screenshots/v1.26/en-repair.jpg"><img src="assets/screenshots/v1.26/en-repair-thumb.jpg" width="210" alt="Repair · EN"></a><br><a href="https://raw.githubusercontent.com/AlexHDman/WinStateDiag/main/assets/screenshots/v1.26/en-repair.jpg">Repair</a></td>
</tr>
</table>

[Страница «Ремонт» в 1.27 · offscreen-снимок](assets/screenshots/v1.27/ru-repair-offscreen.png)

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

[CHANGELOG](CHANGELOG.md) · [WinDiag 1.12](https://github.com/AlexHDman/WinStateDiag/tree/release/v1.12) · [WinStateDiag v1.2.11](https://github.com/AlexHDman/WinStateDiag/tree/v1.2.11) · [Документация WinStateDiag v1.1](https://github.com/AlexHDman/WinStateDiag/blob/6b06c5a1cd1f395ff19a2491f5d32af1a8e413ea/README.md#winstatediag-v11--документация-основной-ветки)
