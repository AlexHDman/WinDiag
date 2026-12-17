use super::*;
use crate::ui::satin;
use egui::{Color32, RichText, Ui};

fn tr(ru: bool, a: &'static str, b: &'static str) -> &'static str {
    if ru { a } else { b }
}

impl Action {
    fn label(self, ru: bool) -> &'static str {
        match self {
            Self::ReTrim => "ReTRIM",
            Self::Analyze => tr(ru, "Анализ фрагментации", "Analyze fragmentation"),
            Self::Defrag => tr(ru, "Дефрагментация", "Defragment"),
        }
    }
}

fn block_text(reason: Block, ru: bool) -> &'static str {
    match reason {
        Block::NoVolume => tr(ru, "Выберите том.", "Select a volume."),
        Block::LinkUnverified => tr(
            ru,
            "Связь тома с физическим диском не подтверждена.",
            "The volume could not be bound to a physical disk.",
        ),
        Block::AccessUnverified => tr(
            ru,
            "Для операции нужен доступный локальный том с буквой.",
            "The operation requires an accessible local volume with a drive letter.",
        ),
        Block::Elevation => tr(
            ru,
            "Запустите WinDiag от имени администратора.",
            "Start WinDiag as administrator.",
        ),
        Block::Critical => tr(
            ru,
            "Состояние накопителя требует проверки. Сначала сохраните резервную копию.",
            "Check the disk condition. Back up the data first.",
        ),
        Block::Unsupported => tr(
            ru,
            "Совместимость операции с этим носителем, шиной или файловой системой не подтверждена.",
            "Operation support for this media, bus or file system has not been established.",
        ),
        Block::TrimPolicy => tr(
            ru,
            "Системная настройка TRIM отключена или недоступна.",
            "The system TRIM setting is disabled or unavailable.",
        ),
        Block::TrimUnverified => tr(
            ru,
            "Поддержка TRIM для этого тома не подтверждена.",
            "TRIM support for this volume is unverified.",
        ),
    }
}

fn error_text(reason: &str, ru: bool) -> &str {
    match reason {
        "INVENTORY_TIMEOUT" => tr(
            ru,
            "Windows не завершила опрос накопителей вовремя.",
            "Windows did not finish the disk inventory in time.",
        ),
        "INVENTORY_FORMAT_INVALID" => tr(
            ru,
            "Получен неполный ответ от Windows Storage.",
            "Windows Storage returned an incomplete response.",
        ),
        "ADMIN_REQUIRED" => block_text(Block::Elevation, ru),
        "PLAN_NO_LONGER_VALID" | "TARGET_CHANGED" => tr(
            ru,
            "Выбранный диск или том изменился. Проверьте цель ещё раз.",
            "The selected disk or volume changed. Review the target again.",
        ),
        "DISK_BUSY" => tr(
            ru,
            "На диске уже выполняется операция.",
            "The disk already has an active operation.",
        ),
        "SUPPORT_OR_ACCESS_CHANGED" => tr(
            ru,
            "Поддержка или доступ к тому больше не подтверждаются.",
            "Volume support or access can no longer be confirmed.",
        ),
        "PREVIOUS_STOP_UNVERIFIED" | "WINDOWS_JOB_STOP_UNVERIFIED" => tr(
            ru,
            "Windows не подтвердила остановку операции. Повторная проверка доступна после перезагрузки.",
            "Windows did not confirm the operation stopped. Revalidation is available after a restart.",
        ),
        "WINDOWS_PROVIDER_TIMEOUT" => tr(
            ru,
            "Истекло время ожидания Windows Storage.",
            "The Windows Storage provider timed out.",
        ),
        "WINDOWS_JOB_COMPLETED" => tr(
            ru,
            "Windows подтвердила завершение.",
            "Windows confirmed completion.",
        ),
        "CANCELLED_BEFORE_START" => tr(
            ru,
            "Операция отменена до запуска Windows.",
            "Cancelled before the Windows operation started.",
        ),
        "SMART_PROVIDER_UNSUPPORTED" => tr(
            ru,
            "Для этого интерфейса доступный SMART-провайдер отсутствует.",
            "A SMART provider for this interface is unavailable.",
        ),
        "SMART_IDENTITY_OR_PROVIDER_UNVERIFIED" | "SMART_IDENTITY_CHANGED" => tr(
            ru,
            "Источник SMART не подтвердил принадлежность данных выбранному диску.",
            "The SMART provider could not verify the selected disk identity.",
        ),
        "WINDOWS_RESULT_UNAVAILABLE" => tr(
            ru,
            "Итог от Windows не получен.",
            "Windows returned no operation result.",
        ),
        _ => reason,
    }
}

fn media(m: Media, ru: bool) -> &'static str {
    match m {
        Media::Ssd => "SSD",
        Media::Hdd => "HDD",
        Media::Unknown => tr(ru, "Тип неизвестен", "Unknown media"),
    }
}

fn unknown(ru: bool) -> &'static str {
    tr(ru, "Нет данных", "No data")
}

fn size(value: Option<u64>, ru: bool) -> String {
    value.map_or_else(|| unknown(ru).into(), |n| crate::measure::display(n, ru))
}

fn disk_name(d: &Disk, ru: bool) -> String {
    format!(
        "{} {} · {} · {} · {}",
        tr(ru, "Диск", "Disk"),
        d.index,
        if d.model.is_empty() {
            unknown(ru)
        } else {
            &d.model
        },
        media(d.media, ru),
        d.bus
    )
}

fn volume_caption(v: &Volume, ru: bool) -> String {
    if !v.letter.is_empty() {
        return format!("{}:", v.letter);
    }
    let purpose = match v.purpose.as_str() {
        "EFI" => "EFI",
        "RECOVERY" => tr(ru, "Восстановление", "Recovery"),
        "SYSTEM" => tr(ru, "Системный", "System"),
        "MSR" => "MSR",
        _ => tr(ru, "Раздел", "Partition"),
    };
    if let Some(number) = v.partition_number {
        return format!("{purpose} {number}");
    }
    v.offset.map_or_else(
        || format!("{purpose} · {}", size(v.size, ru)),
        |offset| format!("{purpose} · {}", size(Some(offset), ru)),
    )
}

fn volume_name(v: &Volume, ru: bool) -> String {
    format!(
        "{} · {} · {}",
        volume_caption(v, ru),
        v.fs,
        size(v.size, ru)
    )
}

fn fact(ui: &mut Ui, key: &str, value: impl AsRef<str>) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(key).strong());
        ui.label(value.as_ref());
    });
}

fn yes_no(value: Option<bool>, ru: bool) -> &'static str {
    match value {
        Some(true) => tr(ru, "Включено", "Enabled"),
        Some(false) => tr(ru, "Отключено", "Disabled"),
        None => unknown(ru),
    }
}

fn service_text(value: &Option<Service>, ru: bool) -> String {
    value.as_ref().map_or_else(
        || unknown(ru).to_string(),
        |v| {
            let state = match v.state.as_str() {
                "Running" => tr(ru, "Работает", "Running"),
                "Stopped" => tr(ru, "Остановлена", "Stopped"),
                _ => &v.state,
            };
            let start = match v.start.as_str() {
                "Auto" => tr(ru, "автоматически", "automatic"),
                "Manual" => tr(ru, "вручную", "manual"),
                "Disabled" => tr(ru, "отключён запуск", "disabled"),
                _ => &v.start,
            };
            format!("{state} · {start}")
        },
    )
}

fn setting(ui: &mut Ui, title: &str, value: impl AsRef<str>, context: &str) {
    ui.collapsing(format!("{} · {}", title, value.as_ref()), |ui| {
        ui.label(context);
    });
}

fn schedule(s: &Settings, ru: bool) -> String {
    let state = match s.schedule_state.as_deref() {
        Some("Ready") => tr(ru, "Готово", "Ready"),
        Some("Running") => tr(ru, "Выполняется", "Running"),
        Some("Disabled") => tr(ru, "Отключено", "Disabled"),
        Some(x) => x,
        None => unknown(ru),
    };
    format!(
        "{} · {} · {} {} · {} {} · {} {} ({})",
        yes_no(s.schedule_enabled, ru),
        state,
        tr(ru, "триггеров", "triggers"),
        s.schedule_triggers
            .map(|v| v.to_string())
            .unwrap_or_else(|| unknown(ru).into()),
        tr(ru, "следующий запуск", "next run"),
        s.schedule_next.as_deref().unwrap_or(unknown(ru)),
        tr(ru, "последний запуск задачи", "last task run"),
        s.schedule_last.as_deref().unwrap_or(unknown(ru)),
        s.schedule_code
            .map(|v| format!("0x{:08X}", v as u32))
            .unwrap_or_else(|| unknown(ru).into()),
    )
}

fn system_settings(ui: &mut Ui, s: &Settings, ru: bool) {
    setting(
        ui,
        tr(
            ru,
            "Плановая оптимизация · Windows",
            "Scheduled optimization · Windows",
        ),
        schedule(s, ru),
        tr(
            ru,
            "Задача Windows обслуживает подходящие тома по расписанию. При отключении это обслуживание нужно планировать отдельно.",
            "The Windows task maintains eligible volumes. Disabling it leaves that maintenance to the operator.",
        ),
    );
    setting(
        ui,
        tr(
            ru,
            "Индексирование · служба Windows Search",
            "Indexing · Windows Search service",
        ),
        service_text(&s.search, ru),
        tr(
            ru,
            "Индекс ускоряет поиск. Остановка службы влияет на скорость и полноту поиска. Состав индексируемых папок здесь не проверяется.",
            "The index speeds up search. Stopping the service affects speed and coverage. Indexed folders are outside this check.",
        ),
    );
    setting(
        ui,
        tr(ru, "SysMain · служба Windows", "SysMain · Windows service"),
        service_text(&s.sysmain, ru),
        tr(
            ru,
            "Управляет предварительной загрузкой. Отключение может изменить время запуска программ.",
            "Manages preloading. Disabling it may change application startup times.",
        ),
    );
    setting(
        ui,
        tr(
            ru,
            "Гибернация · настройка Windows",
            "Hibernate · Windows setting",
        ),
        yes_no(s.hibernate, ru),
        tr(
            ru,
            "Сохраняет сеанс на системном диске. Отключение убирает гибернацию и может отключить быстрый запуск.",
            "Saves the session to the system drive. Turning it off removes hibernate and may disable Fast Startup.",
        ),
    );
    setting(
        ui,
        tr(ru, "Файл подкачки · Windows", "Page file · Windows"),
        format!(
            "{} {} · {}",
            tr(ru, "автоуправление", "automatic management"),
            yes_no(s.pagefile_auto, ru),
            if s.pagefiles.is_empty() {
                unknown(ru).into()
            } else {
                s.pagefiles.join(", ")
            }
        ),
        tr(
            ru,
            "Поддерживает выделение памяти и некоторые типы дампов. Отключение ограничивает оба сценария.",
            "Supports memory commitment and certain dump types. Disabling it can limit both.",
        ),
    );
    setting(
        ui,
        tr(
            ru,
            "Защита системы · политика Windows",
            "System Protection · Windows policy",
        ),
        format!(
            "{} · {} {}",
            if s.protection_disabled_by_policy == Some(true) {
                tr(ru, "Отключена политикой", "Disabled by policy")
            } else {
                tr(
                    ru,
                    "Защита выбранного тома не подтверждена",
                    "Protection for the selected volume is unverified",
                )
            },
            tr(ru, "точек восстановления", "restore points"),
            s.restore_points
                .map(|n| n.to_string())
                .unwrap_or_else(|| unknown(ru).into())
        ),
        tr(
            ru,
            "Точки помогают откатить системные изменения. Отключение ограничивает восстановление.",
            "Restore points can roll back system changes. Disabling protection limits recovery.",
        ),
    );
}

fn counter_name(code: &str, ru: bool) -> &str {
    match code {
        "Hours" => tr(ru, "Наработка, ч", "Power-on hours"),
        "Cycles" => tr(ru, "Число включений", "Power cycles"),
        "Read GB" => tr(ru, "Прочитано, ГБ", "Read, GB"),
        "Written GB" => tr(ru, "Записано, ГБ", "Written, GB"),
        "Spare %" => tr(ru, "Доступный резерв, %", "Available spare, %"),
        "Used %" => tr(ru, "Израсходовано, %", "Used, %"),
        "Critical warning" => tr(ru, "Критическое предупреждение", "Critical warning"),
        "Unsafe shutdowns" => tr(ru, "Нештатные отключения", "Unsafe shutdowns"),
        "Health" => tr(ru, "Состояние", "Health"),
        "°C" => tr(ru, "Температура, °C", "Temperature, °C"),
        "RPM" => tr(ru, "Обороты, об/мин", "RPM"),
        "MEDIA_DATA_INTEGRITY" => tr(ru, "Целостность данных", "Media and data integrity"),
        "ERROR_LOG_ENTRIES" => tr(ru, "Записи журнала контроллера", "Controller log entries"),
        "REALLOCATED" => tr(ru, "Переназначенные сектора", "Reallocated sectors"),
        "PENDING" => tr(ru, "Ожидающие переназначения", "Pending sectors"),
        "UNCORRECTABLE" => tr(ru, "Неисправимые сектора", "Uncorrectable sectors"),
        "INTERFACE_CRC" => tr(ru, "Ошибки CRC интерфейса", "Interface CRC errors"),
        "TEMPERATURE_LIMIT" => tr(
            ru,
            "Достигнут критический порог температуры",
            "Critical temperature threshold reached",
        ),
        _ => code,
    }
}

fn finish_label(status: Status, ru: bool) -> &'static str {
    match status {
        Status::Completed => tr(ru, "Завершено", "Completed"),
        Status::Blocked => tr(ru, "Операция заблокирована", "Operation blocked"),
        Status::Failed => tr(ru, "Ошибка Windows", "Windows error"),
        Status::Cancelled => tr(ru, "Отменено до запуска", "Cancelled before start"),
        Status::StopUnverified => tr(ru, "Остановка не подтверждена", "Stop unconfirmed"),
    }
}

fn summary(ui: &mut Ui, receipt: &Receipt, ru: bool) {
    let seconds = receipt.elapsed_ms as f64 / 1000.;
    fact(
        ui,
        finish_label(receipt.result.status, ru),
        format!(
            "{}: · {} · {seconds:.1} {}",
            receipt.target.letter,
            receipt.target.action.label(ru),
            tr(ru, "с", "s")
        ),
    );
    let detail = error_text(&receipt.result.detail, ru);
    ui.label(match receipt.result.code {
        Some(code) if code != 0 => format!("{detail} (0x{:08X})", code as u32),
        _ => detail.into(),
    });
    if receipt.after.is_none() {
        ui.label(tr(
            ru,
            "Повторный опрос цели недоступен.",
            "Post-operation data is unavailable.",
        ));
    }
    if let Some(before) = &receipt.before {
        fact(
            ui,
            tr(ru, "Свободно перед операцией", "Free before operation"),
            size(before.volume.free, ru),
        );
    }
    if let Some(after) = &receipt.after {
        fact(
            ui,
            tr(ru, "Свободно после операции", "Free after operation"),
            size(after.volume.free, ru),
        );
    }
    if !receipt.provider_detail.is_empty() {
        egui::CollapsingHeader::new(tr(ru, "Ответ Windows", "Windows output"))
            .id_salt(&receipt.id)
            .show(ui, |ui| {
                for message in &receipt.provider_detail {
                    ui.label(message);
                }
            });
    }
}

mod layout;
pub(super) use layout::Tab;
