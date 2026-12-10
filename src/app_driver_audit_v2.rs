mod driver_v2_window {
    use super::*;
    use driver_audit::conflicts::{
        Category as FindingCategory, Confidence, DeviceCondition, Finding, Timing,
    };
    use driver_audit::{RawDevice, conflicts, support};

    #[derive(Clone, Copy, Default, PartialEq)]
    pub(super) enum Section {
        #[default]
        Overview,
        Devices,
        Software,
        Residual,
        Journal,
    }

    #[derive(Clone, Copy, Default, PartialEq)]
    enum Filter {
        #[default]
        All,
        Problems,
        Warnings,
        Healthy,
    }

    type MatchResult = Result<support::MatchingDrivers, String>;

    #[derive(Default)]
    pub(super) struct State {
        pub(super) section: Section,
        filter: Filter,
        show_absent: bool,
        query: String,
        device: Option<usize>,
        lookup: Option<(usize, std::sync::mpsc::Receiver<MatchResult>)>,
        matched: Option<(usize, MatchResult)>,
    }

    impl State {
        pub(super) fn card_open(&self) -> bool {
            self.device.is_some()
        }

        pub(super) fn new_scan(&mut self) {
            self.device = None;
            self.matched = None;
            // The owned read-only worker can finish safely. Its result is
            // discarded and can never join a different audit.
            self.lookup = None;
        }

        fn poll(&mut self, ctx: &egui::Context) {
            if let Some((id, rx)) = &self.lookup {
                match rx.try_recv() {
                    Ok(result) => {
                        self.matched = Some((*id, result));
                        self.lookup = None;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {
                        ctx.request_repaint_after(std::time::Duration::from_millis(100));
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        self.lookup = None;
                    }
                }
            }
        }
    }

    pub(super) fn counts(report: &AuditReport, ru: bool) -> String {
        let audit = &report.analysis;
        let pnp = if audit.devices.is_empty() {
            report.scope_counts().0
        } else {
            audit
                .devices
                .iter()
                .filter(|device| {
                    device.states.contains(&DeviceCondition::MissingDriver)
                        || device.states.contains(&DeviceCondition::DeviceError)
                })
                .count()
        };
        let warnings = report.count(Severity::Warning);
        let software = if audit.observations.coverage.is_empty() {
            "—".to_owned()
        } else {
            audit.software_count().to_string()
        };
        if ru {
            format!(
                "Проверено {}  ·  Ошибки {}  ·  Предупр. {}  ·  Конфликты {}",
                report.devices_scanned, pnp, warnings, software
            )
        } else {
            format!(
                "Checked {}  ·  Errors {}  ·  Warnings {}  ·  Conflicts {}",
                report.devices_scanned, pnp, warnings, software
            )
        }
    }

    fn l(ru: bool, local: &'static str, en: &'static str) -> &'static str {
        if ru { local } else { en }
    }

    fn item_color(assessment: &conflicts::DeviceAssessment) -> egui::Color32 {
        if assessment
            .states
            .iter()
            .any(|s| matches!(s, DeviceCondition::NotPresent | DeviceCondition::Disabled))
        {
            return c::TEXT_MUTED;
        }
        match assessment.severity {
            "PROBLEM" => c::RED_ERROR,
            "WARNING" => c::YELLOW_WARNING,
            "OK" => c::GREEN_SUCCESS,
            _ => c::TEXT_MUTED,
        }
    }

    fn finding_color(finding: &Finding) -> egui::Color32 {
        if finding.timing == Timing::Historical {
            c::TEXT_MUTED
        } else if finding.severity == "PROBLEM" {
            c::RED_ERROR
        } else if finding.confidence == Confidence::Probable {
            egui::Color32::from_rgb(255, 148, 72)
        } else if finding.severity == "WARNING" {
            c::YELLOW_WARNING
        } else {
            c::BLUE_ACCENT
        }
    }

    fn line(ui: &mut egui::Ui, label: &str, value: &str, ru: bool) {
        ui.label(RichText::new(label).color(c::TEXT_MUTED).small());
        ui.label(if value.is_empty() {
            l(ru, "Нет данных", "No data")
        } else {
            value
        });
    }

    fn finding_card(ui: &mut egui::Ui, f: &Finding, report: &AuditReport, ru: bool, i: usize) {
        let title = format!(
            "{} · {} · {} · ×{}",
            if f.component.is_empty() {
                f.category.label(ru)
            } else {
                &f.component
            },
            f.confidence.label(ru),
            f.timing.label(ru),
            f.count
        );
        egui::CollapsingHeader::new(RichText::new(title).strong().color(finding_color(f)))
            .id_salt(("a5-finding", i))
            .show(ui, |ui| {
                ui.label(format!("{} · {}", f.rule_id, f.category.label(ru)));
                ui.label(if ru { f.explanation } else { f.explanation_en });
                if !f.path.is_empty() {
                    line(ui, l(ru, "Путь", "Path"), &f.path, ru);
                }
                if !f.manufacturer.is_empty() || !f.version.is_empty() {
                    ui.label(format!("{} {}", f.manufacturer, f.version));
                }
                ui.label(&f.source);
                if !f.process.is_empty() {
                    line(ui, l(ru, "Процесс", "Process"), &f.process, ru);
                }
                if !f.codes.is_empty() {
                    ui.label(format!("{} {}", l(ru, "Коды", "Codes"), f.codes.join(", ")));
                }
                if !f.first_seen.is_empty() {
                    ui.label(format!("{} — {}", f.first_seen, f.last_seen));
                }
                ui.label(if ru {
                    f.recommendation
                } else {
                    f.recommendation_en
                });
                for n in &f.evidence {
                    if let Some(e) = report.analysis.observations.events.get(*n) {
                        ui.label(
                            RichText::new(format!(
                                "{}  #{} · RecordID {} · {}",
                                e.log,
                                e.id,
                                e.record_id.map_or("—".into(), |id| id.to_string()),
                                e.time
                            ))
                            .small(),
                        );
                        if !e.message.is_empty() {
                            ui.label(&e.message);
                        }
                    }
                }
            });
    }

    pub(super) fn tabs(ui: &mut egui::Ui, section: &mut Section, ru: bool) {
        ui.horizontal_wrapped(|ui| {
            for (value, title) in [
                (Section::Overview, l(ru, "01  Обзор", "01  Overview")),
                (Section::Devices, l(ru, "02  Устройства", "02  Devices")),
                (
                    Section::Software,
                    l(ru, "03  Программные конфликты", "03  Software conflicts"),
                ),
                (
                    Section::Residual,
                    l(ru, "04  Остаточные компоненты", "04  Residual components"),
                ),
                (Section::Journal, l(ru, "05  Журнал", "05  Journal")),
            ] {
                ui.selectable_value(section, value, title);
            }
        });
        ui.separator();
    }

    pub(super) fn content(ui: &mut egui::Ui, state: &mut State, report: &AuditReport, ru: bool) {
        state.poll(ui.ctx());
        match state.section {
            Section::Overview => {
                details::section_title(ui, l(ru, "Сводка последней проверки", "Latest check"));
                ui.label(RichText::new(counts(report, ru)).strong());
                if !report.complete {
                    ui.colored_label(
                        c::YELLOW_WARNING,
                        if report.analysis.observations.interrupted {
                            l(
                                ru,
                                "Проверка остановлена. Показаны собранные данные.",
                                "Check stopped. Collected data is shown.",
                            )
                        } else {
                            l(
                                ru,
                                "Проверка завершилась с ограничениями.",
                                "The check ended with limited coverage.",
                            )
                        },
                    );
                }
                ui.label(l(
                    ru,
                    "События в журнале и текущее состояние показаны отдельно.",
                    "Recorded events and current state are shown separately.",
                ));
                let mut groups: Vec<_> = report
                    .analysis
                    .findings
                    .iter()
                    .enumerate()
                    .filter(|(_, f)| f.timing == Timing::Current)
                    .collect();
                groups.sort_by_key(|(_, f)| f.severity != "PROBLEM");
                for (i, f) in groups {
                    finding_card(ui, f, report, ru, i);
                }
                coverage(ui, report, ru);
            }
            Section::Devices => device_list(ui, state, report, ru),
            Section::Software => software(ui, report, ru),
            Section::Residual => {
                details::section_title(
                    ui,
                    l(
                        ru,
                        "Файлы и регистрации компонентов",
                        "Files and component registrations",
                    ),
                );
                let mut any = false;
                for (i, f) in report
                    .analysis
                    .findings
                    .iter()
                    .enumerate()
                    .filter(|(_, f)| {
                        f.category == FindingCategory::Residual
                            || matches!(
                                f.rule_id,
                                "A5-SERVICE-IMAGE"
                                    | "A5-SERVICE-DLL"
                                    | "A5-FILTER-REFERENCE"
                                    | "A5-AV-REGISTRATION-IMAGE"
                                    | "A5-CSP-IMAGE"
                            )
                    })
                {
                    any = true;
                    finding_card(ui, f, report, ru, i);
                }
                if !any {
                    ui.label(l(
                        ru,
                        "В доступных данных остаточные компоненты не выявлены.",
                        "No residual components were identified in the available data.",
                    ));
                }
                coverage(ui, report, ru);
            }
            Section::Journal => {
                details::section_title(
                    ui,
                    l(
                        ru,
                        "События Windows и покрытие",
                        "Windows events and coverage",
                    ),
                );
                ui.label(format!(
                    "{} {}",
                    l(
                        ru,
                        "Исходных записей с доказательствами",
                        "Raw evidence records"
                    ),
                    report.analysis.observations.events.len()
                ));
                for (i, f) in report
                    .analysis
                    .findings
                    .iter()
                    .enumerate()
                    .filter(|(_, f)| f.timing != Timing::Current)
                {
                    finding_card(ui, f, report, ru, i);
                }
                for e in &report.expected_inactive {
                    ui.label(
                        RichText::new(format!("{} · {} · ×{}", e.module, e.source, e.count))
                            .color(c::TEXT_MUTED),
                    );
                }
                for e in &report.unattributed {
                    ui.label(format!("{} · {} · ×{}", e.module, e.source, e.count));
                }
                coverage(ui, report, ru);
            }
        }
    }

    fn coverage(ui: &mut egui::Ui, report: &AuditReport, ru: bool) {
        egui::CollapsingHeader::new(l(ru, "Покрытие и ограничения", "Coverage and limitations"))
            .default_open(!report.errors.is_empty())
            .show(ui, |ui| {
                for (key, status) in &report.analysis.observations.coverage {
                    let label = match status.as_str() {
                        "COMPLETE" => l(ru, "Получено", "Collected"),
                        "REUSED_SESSION" => l(ru, "Из текущей сессии", "From current session"),
                        "PARTIAL" => l(ru, "Частично", "Partial"),
                        _ => l(ru, "Недоступно", "Unavailable"),
                    };
                    ui.label(format!("{key} · {label}"));
                }
                for gap in report.coverage_gaps() {
                    ui.colored_label(c::YELLOW_WARNING, gap);
                }
            });
    }

    fn software(ui: &mut egui::Ui, report: &AuditReport, ru: bool) {
        details::section_title(ui, l(ru, "Программные конфликты", "Software Conflicts"));
        for (i, f) in report
            .analysis
            .findings
            .iter()
            .enumerate()
            .filter(|(_, f)| f.category != FindingCategory::Residual)
        {
            finding_card(ui, f, report, ru, i);
        }
        let o = &report.analysis.observations;
        egui::CollapsingHeader::new(l(ru, "Защитное ПО", "Security software"))
            .default_open(true)
            .show(ui, |ui| {
                if o.protection.is_empty() {
                    ui.label(l(
                        ru,
                        "Данные о защите недоступны.",
                        "Protection data is unavailable.",
                    ));
                }
                for p in &o.protection {
                    let state = match p.state.as_str() {
                        "ON" => l(ru, "Защита активна", "Protection active"),
                        "OFF" => l(ru, "Защита выключена", "Protection off"),
                        "SNOOZED" => l(ru, "Приостановлена", "Snoozed"),
                        "EXPIRED" => l(ru, "Истёк срок действия", "Expired"),
                        "REGISTERED" => l(ru, "Зарегистрирован", "Registered"),
                        _ => l(
                            ru,
                            "Состояние уточняется по источнику",
                            "See source for state",
                        ),
                    };
                    let realtime = match p.realtime {
                        Some(true) => l(ru, "в реальном времени: включено", "real-time: on"),
                        Some(false) => l(ru, "в реальном времени: выключено", "real-time: off"),
                        None => l(ru, "в реальном времени: нет данных", "real-time: unknown"),
                    };
                    ui.label(format!(
                        "{} · {state} · {} · {realtime} · {}",
                        p.name, p.mode, p.source
                    ));
                }
            });
        egui::CollapsingHeader::new(l(ru, "Криптопровайдеры", "Cryptographic providers")).show(
            ui,
            |ui| {
                for p in &o.crypto {
                    ui.label(format!(
                        "{} · {} · {} · {}",
                        p.name, p.kind, p.version, p.path
                    ));
                }
            },
        );
        egui::CollapsingHeader::new(l(
            ru,
            "Сетевые и системные фильтры",
            "Network and system filters",
        ))
        .show(ui, |ui| {
            for r in &o.references {
                ui.label(format!(
                    "{} · {} · {} · {}",
                    r.kind, r.component_id, r.service, r.target
                ));
            }
        });
        coverage(ui, report, ru);
    }

    fn device_list(ui: &mut egui::Ui, state: &mut State, report: &AuditReport, ru: bool) {
        if let Some(index) = state.device {
            if let (Some(dev), Some(assessment)) = (
                report.device_inventory.get(index),
                report.analysis.devices.get(index),
            ) {
                if details::secondary_button(ui, l(ru, "Назад к списку", "Back to list"), true)
                    .clicked()
                {
                    state.device = None;
                } else {
                    device_card(ui, state, dev, assessment, report, ru);
                }
                return;
            }
            state.device = None;
        }
        ui.horizontal_wrapped(|ui| {
            ui.add(egui::TextEdit::singleline(&mut state.query).hint_text(l(
                ru,
                "Имя, Hardware ID, INF или служба",
                "Name, Hardware ID, INF or service",
            )));
            for (value, label) in [
                (Filter::All, l(ru, "Все", "All")),
                (Filter::Problems, l(ru, "Проблемы", "Problems")),
                (Filter::Warnings, l(ru, "Предупреждения", "Warnings")),
                (Filter::Healthy, l(ru, "Исправные", "Healthy")),
            ] {
                ui.selectable_value(&mut state.filter, value, label);
            }
        });
        ui.horizontal(|ui| {
            let name = l(
                ru,
                "Показывать отсутствующие устройства",
                "Show devices that are not present",
            );
            let (rect, _) = ui.allocate_exact_size(egui::vec2(34.0, 18.0), egui::Sense::hover());
            if crate::ui::satin::switch(
                ui,
                rect,
                ui.id().with("a5-absent"),
                name,
                state.show_absent,
                true,
            )
            .clicked()
            {
                state.show_absent = !state.show_absent;
            }
            ui.label(name);
        });
        let query = state.query.trim().to_lowercase();
        let mut rows: Vec<_> = report
            .analysis
            .devices
            .iter()
            .filter_map(|assessment| {
                let dev = report.device_inventory.get(assessment.inventory_index)?;
                visible(dev, assessment, state.filter, state.show_absent, &query)
                    .then_some((dev, assessment))
            })
            .collect();
        rows.sort_by_key(|(dev, assessment)| {
            (
                match assessment.severity {
                    "PROBLEM" => 0,
                    "WARNING" => 1,
                    "OK" => 3,
                    _ => 2,
                },
                &dev.name,
            )
        });
        ui.label(format!(
            "{} {} / {}",
            l(ru, "Устройств", "Devices"),
            rows.len(),
            report.devices_scanned
        ));
        egui::ScrollArea::vertical()
            .id_salt("a5-device-list")
            .auto_shrink([false, false])
            .show_rows(ui, 36.0, rows.len(), |ui, range| {
                for at in range {
                    let (dev, assessment) = rows[at];
                    let label = if dev.name.is_empty() {
                        dev.pnp_id.as_str()
                    } else {
                        &dev.name
                    };
                    let text = assessment
                        .states
                        .iter()
                        .map(|s| s.label(ru))
                        .collect::<Vec<_>>()
                        .join(" · ");
                    let (rect, response) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 36.0),
                        egui::Sense::click(),
                    );
                    response.widget_info(|| {
                        egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label)
                    });
                    let p = ui.painter();
                    let fill = if response.hovered() {
                        c::BG_CARD_INNER
                    } else {
                        c::BG_CARD
                    };
                    p.rect_filled(rect, 5, fill);
                    p.line_segment(
                        [rect.left_bottom(), rect.right_bottom()],
                        egui::Stroke::new(1.0, c::BORDER_NORMAL),
                    );
                    let t = crate::ui::tokens::typography::TITLE_DRIVERS;
                    crate::ui::paint::text_clipped(
                        p,
                        rect.left() + 58.0,
                        rect.top() + 16.0,
                        (rect.width() - 64.0).max(0.0),
                        label,
                        t,
                        c::TEXT_PRIMARY,
                    );
                    crate::ui::paint::text_clipped(
                        p,
                        rect.left() + 58.0,
                        rect.top() + 31.0,
                        (rect.width() - 64.0).max(0.0),
                        &text,
                        crate::ui::tokens::typography::CAPTION,
                        item_color(assessment),
                    );
                    p.text(
                        rect.left_center() + egui::vec2(8.0, 0.0),
                        egui::Align2::LEFT_CENTER,
                        format!("{:02}", at + 1),
                        egui::FontId::proportional(12.0),
                        c::YELLOW_WARNING,
                    );
                    let glyph = match driver_audit::categorize(dev) {
                        Category::Display => DeviceIcon::Gpu,
                        Category::Audio => DeviceIcon::Audio,
                        Category::Network => DeviceIcon::Ethernet,
                        Category::Storage => DeviceIcon::Storage,
                        Category::Chipset => DeviceIcon::Chip,
                        _ => DeviceIcon::Generic,
                    };
                    crate::ui::paint::icon_device(
                        p,
                        rect.left_center() + egui::vec2(43.0, 0.0),
                        16.0,
                        glyph,
                        c::BLUE_ACCENT,
                    );
                    crate::ui::paint::action_focus(p, rect, &response, 5);
                    if response.on_hover_text(label).clicked() {
                        state.device = Some(assessment.inventory_index);
                    }
                }
            });
    }

    fn visible(
        dev: &RawDevice,
        a: &conflicts::DeviceAssessment,
        filter: Filter,
        show_absent: bool,
        query: &str,
    ) -> bool {
        let absent = a.states.contains(&DeviceCondition::NotPresent);
        let matches_filter = match filter {
            Filter::All => true,
            Filter::Problems => a.severity == "PROBLEM",
            Filter::Warnings => matches!(a.severity, "WARNING" | "INCOMPLETE"),
            Filter::Healthy => a.states == [DeviceCondition::Ok] && a.severity == "OK",
        };
        (show_absent || !absent)
            && matches_filter
            && (query.is_empty()
                || [
                    &dev.name,
                    &dev.pnp_id,
                    &dev.inf,
                    &dev.properties.original_inf,
                    &dev.service,
                    &dev.manufacturer,
                ]
                .into_iter()
                .chain(&dev.properties.hardware_ids)
                .chain(&dev.properties.compatible_ids)
                .any(|field| field.to_lowercase().contains(query)))
    }

    fn device_card(
        ui: &mut egui::Ui,
        state: &mut State,
        dev: &RawDevice,
        a: &conflicts::DeviceAssessment,
        report: &AuditReport,
        ru: bool,
    ) {
        let p = &dev.properties;
        details::section_title(
            ui,
            if dev.name.is_empty() {
                &dev.pnp_id
            } else {
                &dev.name
            },
        );
        ui.colored_label(
            item_color(a),
            a.states
                .iter()
                .map(|s| s.label(ru))
                .collect::<Vec<_>>()
                .join(" · "),
        );
        ui.horizontal_wrapped(|ui| {
            let has_id = !p.hardware_ids.is_empty();
            if details::secondary_button(ui, l(ru, "Копировать ID", "Copy ID"), has_id).clicked()
            {
                ui.ctx().copy_text(p.hardware_ids.join("\n"));
            }
            let official = support::support(dev, &report.analysis.observations);
            let vendor = details::secondary_button(
                ui,
                l(ru, "Сайт производителя", "Manufacturer support"),
                official.is_some(),
            );
            if let Some((name, url)) = official {
                if vendor.on_hover_text(name).clicked() {
                    ui.ctx().open_url(egui::OpenUrl::new_tab(url));
                }
            } else {
                vendor.on_disabled_hover_text(l(
                    ru,
                    "Официальный производитель не подтверждён",
                    "Official manufacturer unconfirmed",
                ));
            }
            if details::secondary_button(ui, "Microsoft Update Catalog", true).clicked() {
                ui.ctx()
                    .open_url(egui::OpenUrl::new_tab(support::catalog_link(dev)));
            }
            if details::primary_button(
                ui,
                l(ru, "Совместимые драйверы", "Compatible drivers"),
                state.lookup.is_none()
                    && !dev.pnp_id.is_empty()
                    && !dev.pnp_source.contains("NOT_PNP"),
            )
            .clicked()
            {
                let (tx, rx) = std::sync::mpsc::channel();
                let id = dev.pnp_id.clone();
                let inf = dev.inf.clone();
                #[cfg(not(test))]
                std::thread::spawn(move || {
                    let _ = tx.send(support::matching_drivers(&id, &inf));
                });
                #[cfg(test)]
                let _ = (tx, id, inf, support::matching_drivers);
                state.lookup = Some((a.inventory_index, rx));
                state.matched = None;
                ui.ctx().request_repaint();
            }
        });
        if state
            .lookup
            .as_ref()
            .is_some_and(|(i, _)| *i == a.inventory_index)
        {
            ui.label(l(
                ru,
                "Windows проверяет совместимость…",
                "Windows is checking compatible packages…",
            ));
            let (rect, _) =
                ui.allocate_exact_size(egui::vec2(ui.available_width(), 7.0), egui::Sense::hover());
            crate::ui::spectrum::paint(ui, rect, None, c::BLUE_ACCENT);
        }
        if let Some((i, result)) = &state.matched
            && *i == a.inventory_index
        {
            match result {
                Ok(r) => {
                    ui.label(l(
                        ru,
                        "Ранжирование и свойства пакетов по данным Windows.",
                        "Package properties and ranking reported by Windows.",
                    ));
                    if r.alternative_count > 0 {
                        ui.colored_label(
                            c::BLUE_ACCENT,
                            format!(
                                "{} · {}",
                                DeviceCondition::CompatibleAlternative.label(ru),
                                r.alternative_count
                            ),
                        );
                    }
                    ui.label(RichText::new(&r.output).monospace());
                }
                Err(e) => {
                    ui.colored_label(
                        c::YELLOW_WARNING,
                        l(
                            ru,
                            "Windows не предоставила список совместимых пакетов.",
                            "Windows did not provide a matching package list.",
                        ),
                    );
                    ui.label(e);
                }
            }
        }
        ui.separator();
        let pnp = dev.error_code.map_or_else(
            || p.pnp_status.clone(),
            |code| format!("{code} {}", p.pnp_status),
        );
        let origin = match a.origin {
            "GENERIC" => l(ru, "Универсальный", "Generic"),
            "MICROSOFT" => "Microsoft",
            "VENDOR" => l(ru, "Поставщик оборудования", "Hardware vendor"),
            _ => l(ru, "Нет данных", "No data"),
        };
        let signature = match dev.signed {
            Some(true) => l(
                ru,
                "Подписан по данным инвентаризации",
                "Reported signed by inventory",
            ),
            Some(false) => l(
                ru,
                "Сведения требуют сверки",
                "Inventory requires verification",
            ),
            None => l(ru, "Нет данных", "No data"),
        };
        for (label, value) in [
            (
                l(ru, "Производитель", "Manufacturer"),
                dev.manufacturer.as_str(),
            ),
            (
                l(ru, "Класс и GUID", "Class and GUID"),
                &format!("{} {}", dev.class, p.class_guid),
            ),
            ("Hardware ID", &p.hardware_ids.join("\n")),
            ("Compatible IDs", &p.compatible_ids.join("\n")),
            ("Instance ID", &dev.pnp_id),
            (
                l(ru, "Шина и тип перечисления", "Bus and enumeration"),
                &format!("{} {}", p.enumerator, p.device_kind),
            ),
            (
                "VEN/DEV · VID/PID · SUBSYS · REV",
                &format!(
                    "{} / {} · {} · {}",
                    p.vendor_id, p.device_id, p.subsystem_id, p.revision
                ),
            ),
            (
                l(ru, "PnP и источник", "PnP and source"),
                &format!("{pnp} · {}", dev.pnp_source),
            ),
            (l(ru, "Происхождение", "Origin"), origin),
            (
                l(ru, "INF / исходный INF", "INF / original INF"),
                &format!("{} / {}", dev.inf, p.original_inf),
            ),
            (
                l(ru, "Поставщик и версия", "Provider and version"),
                &format!("{} {}", dev.provider, dev.version),
            ),
            (l(ru, "Дата драйвера", "Driver date"), &dev.date),
            (
                l(ru, "Служба и файл", "Service and image"),
                &format!("{} · {}", dev.service, p.image_path),
            ),
            (
                l(ru, "Подпись", "Signature"),
                &format!("{signature} · {} · {}", p.image_signature, p.signer),
            ),
            (l(ru, "Источники", "Sources"), &p.sources.join(", ")),
        ] {
            line(ui, label, value.trim_matches([' ', '·', '/']), ru);
        }
        if let Some(item) = report
            .items
            .iter()
            .find(|it| !it.pnp_id.is_empty() && it.pnp_id.eq_ignore_ascii_case(&dev.pnp_id))
        {
            ui.separator();
            details::section_title(ui, l(ru, "Доказательства", "Evidence"));
            for e in &item.evidence {
                let reason = if ru {
                    e.reason.as_str()
                } else {
                    match e.kind {
                        driver_audit::EvidenceKind::PnpError => "Windows PnP problem code",
                        driver_audit::EvidenceKind::Unsigned => {
                            "Image/catalog signature verification"
                        }
                        driver_audit::EvidenceKind::CodeIntegrity => "Code Integrity verification",
                        driver_audit::EvidenceKind::DeviceLoadFailure
                        | driver_audit::EvidenceKind::BootDriverLoadFailure => "Driver load event",
                        _ => e.kind.code(),
                    }
                };
                ui.label(format!(
                    "{reason} · {} · {} · ×{} · {} — {}",
                    e.source,
                    e.event_id.map_or("—".into(), |id| format!("#{id}")),
                    e.count,
                    e.first_seen,
                    e.last_seen
                ));
            }
        }
        if !dev.service.is_empty() {
            for (i, f) in report
                .analysis
                .findings
                .iter()
                .enumerate()
                .filter(|(_, f)| f.component.eq_ignore_ascii_case(&dev.service))
            {
                finding_card(ui, f, report, ru, i);
            }
        }
        if details::secondary_button(ui, l(ru, "Копировать сведения", "Copy details"), true)
            .clicked()
            && let Ok(text) = serde_json::to_string_pretty(dev)
        {
            ui.ctx().copy_text(text);
        }
    }

    #[cfg(test)]
    pub(super) fn seed_artifact(app: &mut WinStateDiagApp, scene: &str) {
        use driver_audit::inventory::{DeviceProperties, EventRecord, FileState, Service};
        let observations = driver_audit::inventory::Observations {
            services: vec![Service {
                name: "EXPC-FIXTURE-FILTER".into(),
                display_name: "EXPC fixture filter".into(),
                kind: "driver".into(),
                path: "C:\\Windows\\System32\\drivers\\Example.sys".into(),
                path_state: FileState::Missing,
                start_mode: "System".into(),
                source: "Win32_SystemDriver".into(),
                ..Default::default()
            }],
            events: vec![EventRecord {
                id: 7000,
                record_id: Some(552),
                log: "System".into(),
                provider: "Service Control Manager".into(),
                tag: "SCM7000".into(),
                time: "2026-12-05T21:08:00".into(),
                level: 2,
                data: vec![
                    ("param1".into(), "EXPC-FIXTURE-FILTER".into()),
                    ("param2".into(), "%%2".into()),
                ],
                ..Default::default()
            }],
            coverage: [
                ("Win32_Service".into(), "COMPLETE".into()),
                ("NDIS bindings".into(), "COMPLETE".into()),
            ]
            .into(),
            ..Default::default()
        };
        let mut devices = vec![RawDevice {
            class: "Net".into(),
            name: "PCIe Network Adapter · fixture".into(),
            pnp_id: "PCI\\VEN_8086&DEV_0001\\FIXTURE12".into(),
            pnp_source: "Win32_PnPEntity".into(),
            error_code: Some(28),
            manufacturer: "Intel".into(),
            properties: DeviceProperties {
                hardware_ids: vec!["PCI\\VEN_8086&DEV_0001&SUBSYS_00001234&REV_01".into()],
                compatible_ids: vec!["PCI\\CC_0200".into()],
                present: Some(true),
                enumerator: "PCI".into(),
                device_kind: "HARDWARE_BUS_ENUMERATED".into(),
                ..Default::default()
            },
            ..Default::default()
        }];
        for i in 0..24 {
            devices.push(RawDevice {
                name: format!("EXPC fixture device {i:02}"),
                class: "System".into(),
                pnp_id: format!("ROOT\\DEMO\\{i:04}"),
                pnp_source: "Win32_PnPEntity".into(),
                error_code: Some(if i < 21 { 0 } else { 45 }),
                ..Default::default()
            });
        }
        let mut report = driver_audit::classify(&driver_audit::RawAudit {
            complete: true,
            generated: "2026-12-06T11:00:00".into(),
            window_days: 30,
            devices,
            observations,
            ..Default::default()
        });
        app.page = Page::Diagnostics;
        app.drivers_open = !matches!(scene, "a5-card" | "a5-status");
        app.driver_ui.section = match scene {
            "a5-devices" | "a5-device-card" => Section::Devices,
            "a5-software" => Section::Software,
            "a5-residual" => Section::Residual,
            "a5-journal" => Section::Journal,
            _ => Section::Overview,
        };
        if scene == "a5-device-card" {
            app.driver_ui.device = Some(0);
        }
        if scene == "a5-legacy" {
            report.analysis = Default::default();
        }
        if scene == "a5-status" {
            app.drivers_open = false;
            app.driver_audit = DriverAuditState::Running(std::sync::mpsc::channel().1);
            *app.driver_progress.lock().unwrap() = "Device metadata: 13/25; 4.6 s".into();
        } else {
            app.driver_audit = DriverAuditState::Done(Box::new(report));
        }
    }

    #[cfg(test)]
    #[test]
    fn query_uses_hardware_id_and_absent_filter_is_separate() {
        let mut dev = RawDevice {
            name: "USB test".into(),
            ..Default::default()
        };
        dev.properties.hardware_ids = vec!["USB\\VID_1234&PID_0001".into()];
        let mut a = conflicts::DeviceAssessment {
            states: vec![DeviceCondition::Ok],
            severity: "OK",
            ..Default::default()
        };
        assert!(visible(&dev, &a, Filter::Healthy, false, "vid_1234"));
        a.states = vec![DeviceCondition::NotPresent];
        assert!(!visible(&dev, &a, Filter::All, false, "vid_1234"));
        assert!(visible(&dev, &a, Filter::All, true, "vid_1234"));
        assert!(!visible(&dev, &a, Filter::Healthy, true, "vid_1234"));
    }
}
