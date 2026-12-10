# Дорожная карта WinDiag

## WinDiag 1.43 · Центр анализа Windows

Локальная поставка включает историю и диаграмму в B6, выводы по локальным правилам, CDB, сравнение и инженерный отчёт. Ход приёмки и отличия проверок фиксируются в материалах 1.43.

В 1.43 исправлен повторный запуск финализации завершённой диагностики. В нативной приёмке дополнительно проверить MAIN/FULL, 10 минут покоя после FULL, повторный запуск, ручной экспорт ZIP и AI.md, восстановление после ошибки записи и закрытие. Измеритель и примеры находятся в материалах 1.43.

Открытая нативная приёмка охватывает пользовательские переходы в IntelliBSOD, установку и восстановление WinDbg в интерактивном изолированном сеансе и проверку исходных дампов меню «Пуск» с разрешения владельца. [Описание IntelliBSOD](INTELLIBSOD.md)


## WinDiag 1.41 · 07.12.2026

**PARTIAL · LIVE PENDING.** Локальный portable на базе 1.41-lifecycle. В A6 уплотнён журнал, в A9 окончание проверки firmware связано с результатом A5. В A1 разделены источники данных памяти. В B4 обновлены обзор, SMART и история с привязкой операции к тому. В B6 доступны заключение и сравнение, в Privacy — предпросмотр и выборочный откат.

EXE 86 129 152 байт, SHA256 `C67D3A44EBE2AF15FC6B2F4FC439D5B3D454F650399CB06BFDE52120D0F5A707`. Рабочее дерево `codex/windiag-1.41@ad78c9caf0e7cdd1770b022f1b7d928dfc0d799a` с локальными правками. [EXE](<C:/AI/WinDiag/dist/WinDiag-v1.41-final/WinDiag.exe>) · [ZIP](<C:/AI/WinDiag/dist/WinDiag-v1.41-final/WinDiag-v1.41.zip>) · [Отчёт и матрица](<C:/AI/WinDiag/release-evidence/v1.41/integrated-addendum/WINDIAG_1_41_INTEGRATED.md>)

Следующая согласуемая фаза — пользовательская нативная приёмка. В неё входят полный проход A9, интерактивные B4/B6/C8, 20 циклов запуска и выхода и фоновые сценарии. Изменения Windows проверяются на изолированном стенде.

---

# Roadmap

WinStateDiag v0.4.0 is feature-complete and frozen.

Future work is limited to:
- confirmed bugs (see `KNOWN_BUGS.md`);
- compatibility fixes;
- validated user feedback.

Out of scope for WinStateDiag: repair or recovery functionality, Windows Server, x86, Linux/macOS, installer, telemetry, auto-updater.

The machine-readable `manifest.json` in every report is designed so that separate tools can consume WinStateDiag reports in the future; no such integration is part of WinStateDiag today.
