use crate::repair_center::{DismRestoreOptions, DismSource, DismSourceKind};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum DismMode {
    Check,
    #[default]
    Scan,
    Restore,
    Store,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum SfcMode {
    #[default]
    Verify,
    Restore,
    VerifyFile,
    RestoreFile,
}

struct CenterSettings {
    dism_mode: DismMode,
    sfc_mode: SfcMode,
    automatic: bool,
    source: DismSource,
    auto_index: bool,
    online_fallback: bool,
    verify_dism: bool,
    verify_sfc: bool,
    sfc_path: String,
    stabilization_cleanup: bool,
    stabilization_reset: bool,
    stabilization_backup: bool,
    create_point: bool,
    stabilization_verify: bool,
}

impl Default for CenterSettings {
    fn default() -> Self {
        Self {
            dism_mode: DismMode::Scan,
            sfc_mode: SfcMode::Verify,
            automatic: true,
            source: DismSource {
                kind: DismSourceKind::Iso,
                path: String::new(),
                candidate: None,
                index: None,
            },
            auto_index: true,
            online_fallback: false,
            verify_dism: true,
            verify_sfc: false,
            sfc_path: String::new(),
            stabilization_cleanup: true,
            stabilization_reset: false,
            stabilization_backup: false,
            create_point: false,
            stabilization_verify: true,
        }
    }
}

impl CenterSettings {
    fn source(&self) -> DismSource {
        if self.automatic {
            DismSource {
                kind: DismSourceKind::WindowsUpdate,
                path: String::new(),
                candidate: None,
                index: None,
            }
        } else {
            self.source.clone()
        }
    }

    fn clear_source_selection(&mut self) {
        self.source.index = None;
        self.source.candidate = None;
    }
}

fn repair_option(
    ui: &mut egui::Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    title: &str,
    help: &str,
    selected: bool,
    width: f32,
) -> bool {
    use ui::satin;
    let id = ui.id().with(id);
    let (rect, _) = ui.allocate_exact_size(
        egui::vec2(width, if help.is_empty() { 37. } else { 66. }),
        egui::Sense::hover(),
    );
    let r = ui.interact(rect, id, egui::Sense::click());
    r.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::RadioButton, true, selected, title)
    });
    let surface = if selected {
        satin::CONTROL
    } else {
        satin::TOOL
    };
    satin::surface(ui.painter(), rect, 8, surface);
    if r.hovered() && !selected {
        ui.painter().rect_stroke(
            rect,
            8,
            egui::Stroke::new(1., satin::INFO),
            egui::StrokeKind::Inside,
        );
    }
    let y = if help.is_empty() {
        rect.center().y + 4.
    } else {
        rect.top() + 24.
    };
    ui::paint::text_clipped(
        ui.painter(),
        rect.left() + 11.,
        y,
        rect.width() - 22.,
        title,
        rl::style(16., Weight::Semibold),
        satin::TEXT,
    );
    if !help.is_empty() {
        ui::paint::text_clipped(
            ui.painter(),
            rect.left() + 11.,
            rect.bottom() - 14.,
            rect.width() - 22.,
            help,
            rl::style(13., Weight::Regular),
            satin::MUTED,
        );
    }
    ui::paint::action_focus(ui.painter(), rect, &r, 8);
    let tip = if help.is_empty() {
        title.to_owned()
    } else {
        format!("{title}\n{help}")
    };
    r.on_hover_text(tip).clicked()
}

fn setup_text(ui: &mut egui::Ui, text: &str) {
    ui.label(
        egui::RichText::new(text)
            .size(17.)
            .strong()
            .color(ui::satin::CYAN),
    );
}

fn dism_kind_label(kind: DismSourceKind, ru: bool) -> &'static str {
    let tr = |a, b| repair_extra_text(ru, a, b);
    match kind {
        DismSourceKind::Iso => tr("ISO-образ", "ISO image"),
        DismSourceKind::WimEsd => "WIM / ESD",
        DismSourceKind::Folder => tr("Папка", "Folder"),
        DismSourceKind::WindowsUpdate => "Windows Update",
    }
}

fn status_allows_source(value: &CenterJson) -> bool {
    crate::repair_center::field(value, "Status") == "COMPATIBLE"
}

fn selected_source_image<'a>(
    settings: &CenterSettings,
    probe: &'a CenterJson,
) -> Option<&'a CenterJson> {
    use crate::repair_center::{field, rows};
    let source = &settings.source;
    if source.index.is_none() && source.candidate.is_none() {
        return probe
            .get("Selected")
            .filter(|image| settings.auto_index && !field(image, "Status").is_empty());
    }
    let mut matches = rows(probe, "Images").iter().filter(|image| {
        source
            .candidate
            .as_deref()
            .is_none_or(|p| p == field(image, "Candidate"))
            && source
                .index
                .is_none_or(|i| source_image_index(image) == Some(i))
    });
    matches.next().filter(|_| matches.next().is_none())
}

fn inspected_source_image<'a>(
    settings: &CenterSettings,
    probe: &'a CenterJson,
) -> Option<&'a CenterJson> {
    selected_source_image(settings, probe).or_else(|| {
        match crate::repair_center::rows(probe, "Images") {
            [image] => Some(image),
            _ => None,
        }
    })
}

fn source_image_index(image: &CenterJson) -> Option<u32> {
    crate::repair_center::number(image, "Index")
        .filter(|i| (1.0..=f64::from(u32::MAX)).contains(i) && i.fract() == 0.0)
        .map(|i| i as u32)
}

fn verified_source_index(
    settings: &CenterSettings,
    probe: Option<&CenterJson>,
) -> Option<DismSource> {
    use crate::repair_center::field;
    let mut source = settings.source();
    if source.kind == DismSourceKind::WindowsUpdate {
        return Some(source);
    }
    let selected =
        selected_source_image(settings, probe?).filter(|image| status_allows_source(image))?;
    let choice = field(selected, "Candidate");
    source.candidate = Some((!choice.is_empty()).then_some(choice)?.into());
    source.index = Some(source_image_index(selected)?);
    Some(source)
}

impl WinStateDiagApp {
    fn draw_windows_options(
        &mut self,
        ui: &mut egui::Ui,
        a: &mut CenterActions,
        ru: bool,
        busy: bool,
        check: DeepCheck,
    ) {
        use crate::repair_center::{field, parse};
        use ui::satin::{self, Icon};
        let tr = |a, b| repair_extra_text(ru, a, b);
        let latest = self
            .repair_center
            .latest(|op| match check {
                DeepCheck::Dism => matches!(
                    op,
                    CenterOp::CheckSystem(DeepCheck::Dism)
                        | CenterOp::DismCheckHealth
                        | CenterOp::DismRestore(_)
                        | CenterOp::ComponentAnalysis
                ),
                DeepCheck::Sfc => matches!(
                    op,
                    CenterOp::CheckSystem(DeepCheck::Sfc)
                        | CenterOp::SfcRestore
                        | CenterOp::SfcFile { .. }
                ),
                _ => false,
            })
            .cloned();
        let probe=self.repair_center.latest(|op| matches!(op,CenterOp::DismSourceProbe(source)
            if source.kind==self.repair_center.settings.source.kind && source.path==self.repair_center.settings.source.path))
            .and_then(|r|parse(&r.raw)).and_then(|v|v.get("Source").cloned());

        let body_height = (ui.available_height() - 96.).max(138.);
        let (operation,source_focus)=egui::ScrollArea::vertical().id_salt(("servicing-options",check.key()))
            .max_height(body_height).auto_shrink([false,false]).show(ui,|ui| {
        setup_text(ui,tr("Выбор операции","Select operation"));
        let operation;
        let mut source_focus=false;
        let settings=&mut self.repair_center.settings;
        let spacing=ui.spacing().item_spacing.x;
        let button_width=((ui.available_width()-spacing)*0.5).max(178.);
        if check==DeepCheck::Dism {
            ui.horizontal_wrapped(|ui| {
                let options=[
                    (DismMode::Check,tr("Быстрая проверка","Quick check"),"CheckHealth"),
                    (DismMode::Scan,tr("Глубокая проверка","Deep scan"),"ScanHealth"),
                    (DismMode::Restore,tr("Восстановление","Restore"),"RestoreHealth"),
                    (DismMode::Store,tr("Анализ хранилища","Storage analysis"),"AnalyzeComponentStore"),
                ];
                for (i,(mode,title,help)) in options.into_iter().enumerate() {
                    if repair_option(ui,("dism-mode",i),title,help,settings.dism_mode==mode,button_width) {
                        settings.dism_mode=mode;
                    }
                }
            });
            ui.label(match settings.dism_mode {
                DismMode::Check=>tr("Читает сохранённый признак повреждения DISM. Новое сканирование не выполняется.",
                    "Reads the existing DISM corruption flag without a new scan."),
                DismMode::Scan=>tr("Сканирует хранилище компонентов Windows на наличие повреждений.",
                    "Scans the Windows component store for corruption."),
                DismMode::Restore=>tr("Восстанавливает хранилище с выбранным источником.",
                    "Repairs the component store using the selected source."),
                DismMode::Store=>tr("Измеряет компоненты и показывает рекомендации по очистке.",
                    "Measures the component store and reports cleanup recommendations."),
            });
            match settings.dism_mode {
                DismMode::Check=>operation=Some(CenterOp::DismCheckHealth),
                DismMode::Scan=>operation=Some(CenterOp::CheckSystem(DeepCheck::Dism)),
                DismMode::Store=>operation=Some(CenterOp::ComponentAnalysis),
                DismMode::Restore=>{
                    draw_dism_source_settings(ui,settings,probe.as_ref(),a,ru,busy);
                    source_focus=true;
                    operation=verified_source_index(settings,probe.as_ref()).map(|source| {
                        let allow_windows_update=source.kind==DismSourceKind::WindowsUpdate || settings.online_fallback;
                        CenterOp::DismRestore(DismRestoreOptions{source,allow_windows_update,
                            verify_scan_health:settings.verify_dism,verify_sfc:settings.verify_sfc})
                    });
                }
            }
        } else {
            ui.horizontal_wrapped(|ui| {
                let options=[
                    (SfcMode::Verify,tr("Проверить файлы Windows","Verify Windows files"),"/verifyonly"),
                    (SfcMode::Restore,tr("Восстановить файлы Windows","Repair Windows files"),"/scannow"),
                    (SfcMode::VerifyFile,tr("Проверить отдельный файл","Verify one file"),"/verifyfile"),
                    (SfcMode::RestoreFile,tr("Восстановить отдельный файл","Repair one file"),"/scanfile"),
                ];
                for (i,(mode,title,help)) in options.into_iter().enumerate() {
                    if repair_option(ui,("sfc-mode",i),title,help,settings.sfc_mode==mode,button_width) {
                        settings.sfc_mode=mode;
                    }
                }
            });
            operation=Some(match settings.sfc_mode {
                SfcMode::Verify=>CenterOp::CheckSystem(DeepCheck::Sfc),
                SfcMode::Restore=>CenterOp::SfcRestore,
                mode=>{
                    ui.add_space(5.);
                    ui.label(tr("Полный путь к системному файлу","Full path to the system file"));
                    ui.add(egui::TextEdit::singleline(&mut settings.sfc_path).desired_width(f32::INFINITY));
                    if repair_button(ui,tr("Выбрать файл","Choose file"),Some(Icon::Folder),satin::BRONZE,!busy).clicked()
                        && let crate::win_dialog::SavePick::Path(p)=crate::win_dialog::open_repair_file(&exe_dir(),"",false,true)
                    {
                        settings.sfc_path=p.to_string_lossy().into_owned();
                    }
                    CenterOp::SfcFile {path:settings.sfc_path.trim().into(),repair:mode==SfcMode::RestoreFile}
                }
            });
        }

        let area=operation.as_ref();
        ui.add_space(6.);
        if let Some(op)=area {
            setup_text(ui,tr("Команда","Command"));
            ui.label(egui::RichText::new(op.command_preview()).monospace().size(14.));
        }
        if let Some(record)=latest.as_ref() {
            ui.separator();
            setup_text(ui,tr("Последний результат","Latest result"));
            if let Some(v)=parse(&record.raw) {
                let code=field(&v,"Status");
                let tone=TerminalTone::from_status(code);
                let status=center_status(code,ru);
                let caption=if tone==TerminalTone::Verified {format!("✓ {status}")}else{status.into()};
                ui.label(egui::RichText::new(caption).color(tone.color()));
                if let Some(hint)=dism_error_hint(&record.raw,ru) {
                    ui.label(hint);
                }
            }
            self.center_show_record(ui,record,ru);
        }
            (operation,source_focus)
        }).inner;
        ui.separator();
        let area = operation.as_ref();
        let allow = area.is_some_and(CenterOp::valid) && !busy;
        let caption = if source_focus || area.is_some_and(CenterOp::mutating) {
            tr("Продолжить восстановление", "Review repair")
        } else {
            tr("Запустить", "Run")
        };
        ui.horizontal_wrapped(|ui| {
            let run = repair_button(ui, caption, Some(Icon::Play), satin::BLUE, allow);
            crate::repair_layout::record(
                ui,
                "c1.settings.run",
                run.rect,
                Some("repair.settings.run"),
                Some(caption),
                Some(allow),
                None,
            );
            if run.clicked()
                && let Some(op) = operation.clone()
            {
                if op.mutating() {
                    a.stage = Some(op);
                } else {
                    a.run = Some(op);
                }
            }
            if let Some(dir) = self.repair_center.active_directory.clone()
                && repair_button(
                    ui,
                    tr("Живой журнал", "Live log"),
                    Some(Icon::Report),
                    satin::TOOL,
                    true,
                )
                .clicked()
            {
                self.repair_center.log = Some((dir, String::new()));
            }
            if let Some(record) = latest.as_ref() {
                if repair_button(
                    ui,
                    tr("Сохранить отчёт", "Save report"),
                    Some(Icon::Save),
                    satin::TOOL,
                    true,
                )
                .clicked()
                    && let crate::win_dialog::SavePick::Path(path) =
                        crate::win_dialog::save_markdown(
                            &self.reports_root,
                            &format!("{}-result.md", check.key()),
                            tr("Сохранить отчёт", "Save report"),
                        )
                {
                    let data = format!("# {}\n\n{}", check.key(), record.raw);
                    if let Err(error) = std::fs::write(&path, data) {
                        self.repair_center.message = error.to_string();
                    }
                }
                if check == DeepCheck::Sfc {
                    let cbs = record.directory.join("operation-CBS.log");
                    if repair_button(
                        ui,
                        tr("Записи CBS", "CBS records"),
                        Some(Icon::Report),
                        satin::TOOL,
                        cbs.is_file(),
                    )
                    .clicked()
                    {
                        a.shell = Some(cbs);
                    }
                }
            }
            if check == DeepCheck::Dism {
                let windowsdir = std::env::var_os("SystemRoot").map(PathBuf::from);
                if repair_button(
                    ui,
                    tr("Открыть DISM.log", "Open DISM.log"),
                    Some(Icon::Folder),
                    satin::TOOL,
                    windowsdir.is_some(),
                )
                .clicked()
                {
                    a.shell = windowsdir.map(|root| root.join("Logs/DISM/dism.log"));
                }
                let combined = self
                    .deep_check_at(DeepCheck::Dism.step_index())
                    .is_some_and(crate::repair::eligible)
                    && self
                        .deep_check_at(DeepCheck::Sfc.step_index())
                        .is_some_and(crate::repair::eligible);
                if !source_focus
                    && combined
                    && repair_button(ui, "DISM → SFC", Some(Icon::Shield), satin::VIOLET, !busy)
                        .clicked()
                {
                    a.repair = Some((DeepCheck::Dism, true, false));
                }
            }
        });
    }

    fn draw_stabilization(
        &mut self,
        ui: &mut egui::Ui,
        a: &mut CenterActions,
        ru: bool,
        busy: bool,
    ) {
        use crate::repair_center::{field, parse};
        use ui::satin::{self, Icon};
        let tr = |a, b| repair_extra_text(ru, a, b);
        let check = self
            .repair_center
            .latest(|op| *op == CenterOp::StabilizationCheck)
            .cloned();
        let ready = check
            .as_ref()
            .and_then(|r| parse(&r.raw))
            .is_some_and(|v| field(&v, "Status") == "STABILIZATION_READY");
        ui.label(tr("1 Готовность  →  2 DISM  →  3 SFC  →  4 WinSxS","1 Readiness  →  2 DISM  →  3 SFC  →  4 WinSxS"));
        ui.label(tr("5 Рекомендации  →  6 Защита и резервная копия  →  7 Подтверждение и работа","5 Recommendations  →  6 Protection and backup  →  7 Confirm and run"));
        ui.label(tr("8 Повторная проверка  →  9 Сравнение до и после","8 Verify again  →  9 Before and after"));
        ui.small(tr("Диагностический снимок не заменяет резервную копию.","A diagnostic snapshot does not replace a backup."));
        if repair_button(
            ui,
            tr("Проверить готовность", "Check readiness"),
            Some(Icon::Search),
            satin::BLUE,
            !busy,
        )
        .clicked()
        {
            a.run = Some(CenterOp::StabilizationCheck);
        }
        if let Some(r) = check.as_ref() {
            let mut path = r.directory.join("stabilization-snapshot.json");
            if !path.is_file() {
                path = r.directory.join("stabilization-preflight.json");
            }
            if let Some(readiness) = parse(&r.raw).and_then(|v| v.get("Readiness").cloned()) {
                let reason = field(&readiness, "Reason");
                let status = match reason {
                    "PENDING_REBOOT" => tr(
                        "Windows ожидает перезагрузку.",
                        "Windows has a pending reboot.",
                    ),
                    "MSI_TRANSACTION_ACTIVE" => tr(
                        "Выполняется транзакция Windows Installer.",
                        "A Windows Installer transaction is active.",
                    ),
                    "MSI_TRANSACTION_UNCONFIRMED" => tr(
                        "Состояние транзакции Windows Installer не подтверждено.",
                        "Windows Installer transaction state is unconfirmed.",
                    ),
                    "PENDING_SERVICING" => tr(
                        "Есть ожидающие пакеты Windows.",
                        "Windows has pending packages.",
                    ),
                    "WINDIAG_SERVICING_ACTIVE" => tr(
                        "Другая операция WinDiag уже выполняется.",
                        "Another WinDiag servicing operation is active.",
                    ),
                    "ADMIN_REQUIRED" => tr(
                        "Откройте WinDiag с правами администратора.",
                        "Open WinDiag as administrator.",
                    ),
                    "INTEGRITY_NOT_CONFIRMED" => tr(
                        "Проверки целостности не подтвердили готовность.",
                        "Integrity checks did not confirm readiness.",
                    ),
                    "" if ready=>tr("Предварительная проверка пройдена.","Preflight passed."),
                    "READY" => tr("Предварительная проверка пройдена.", "Preflight passed."),
                    _ => tr(
                        "Не удалось подтвердить готовность. См. журнал.",
                        "Readiness could not be confirmed. See log.",
                    ),
                };
                ui.label(status)
                    .on_hover_text(format!("{reason} · {}", field(&readiness, "Error")));
                if let Some(count) = crate::repair_center::number(&readiness, "PendingRenameItems")
                    && count > 0.0
                {
                    ui.label(format!(
                        "{}: {count}",
                        tr(
                            "Записей в очереди переименования",
                            "Pending file rename entries"
                        )
                    ));
                }
            }
            if repair_button(
                ui,
                tr("Открыть снимок", "Open snapshot"),
                Some(Icon::Folder),
                satin::BRONZE,
                path.is_file(),
            )
            .clicked()
            {
                a.shell = Some(path);
            }
            self.center_show_record(ui, r, ru);
        }
        ui.separator();
        setup_text(ui, tr("6 · Подготовка очистки", "6 · Prepare cleanup"));
        let settings = &mut self.repair_center.settings;
        repair_toggle(
            ui,
            "component-cleanup",
            tr("Обычная очистка компонентов", "Standard component cleanup"),
            &mut settings.stabilization_cleanup,
            false,
        );
        repair_toggle(
            ui,
            "reset-base",
            tr("Глубокая очистка ResetBase", "Deep cleanup with ResetBase"),
            &mut settings.stabilization_reset,
            false,
        );
        repair_toggle(
            ui,
            "post-clean-verification",
            tr("Контрольная проверка после очистки", "Verify after cleanup"),
            &mut settings.stabilization_verify,
            false,
        );
        if let Some(value) = check.as_ref().and_then(|r| parse(&r.raw))
            && let Some(protection) = value.get("Protection")
        {
            ui.label(format!(
                "{} · {} · {} {} {}",
                tr("Восстановление системы", "System restore"),
                field(protection, "State"),
                field(protection, "Latest"),
                field(protection, "Time"),
                field(protection, "Reason")
            ));
        }
        repair_toggle(
            ui,
            "create-restore-point",
            tr(
                "Создать и проверить точку восстановления до очистки",
                "Create and verify a restore point before cleanup",
            ),
            &mut settings.create_point,
            false,
        );
        ui.label(tr(
            "Точка не гарантирует откат. При ошибке её создания очистка не начнётся.",
            "Restore is not guaranteed. A requested point must be verified before cleanup.",
        ));
        if settings.stabilization_reset {
            ui.label(tr(
                "Установленные обновления после ResetBase нельзя будет удалить.",
                "Installed updates cannot be uninstalled after ResetBase.",
            ));
            repair_toggle(
                ui,
                "backup-confirmed",
                tr(
                    "Актуальный резервный образ проверен",
                    "I have verified a current system backup",
                ),
                &mut settings.stabilization_backup,
                true,
            );
        } else {
            settings.stabilization_backup = false;
        }
        let permitted = !busy
            && ready
            && (settings.stabilization_cleanup || settings.stabilization_reset)
            && (!settings.stabilization_reset || settings.stabilization_backup);
        if repair_button(
            ui,
            tr("Просмотреть план очистки", "Review cleanup plan"),
            Some(Icon::Play),
            satin::GREEN,
            permitted,
        )
        .clicked()
        {
            a.stage = Some(if settings.stabilization_reset {
                CenterOp::ComponentResetBase
            } else {
                CenterOp::ComponentCleanup
            });
        }
        if let Some(result) = self
            .repair_center
            .latest(|op| {
                matches!(
                    op,
                    CenterOp::ComponentCleanup | CenterOp::ComponentResetBase
                )
            })
            .cloned()
        {
            setup_text(ui, tr("7–9 · Выполнение и итог", "7–9 · Execution and outcome"));
            self.center_show_record(ui, &result, ru);
        }
    }
}

fn draw_dism_source_settings(
    ui: &mut egui::Ui,
    settings: &mut CenterSettings,
    probe: Option<&CenterJson>,
    a: &mut CenterActions,
    ru: bool,
    busy: bool,
) {
    use crate::repair_center::{field, number, rows};
    use ui::satin::{self, Icon};
    let tr = |a, b| repair_extra_text(ru, a, b);
    ui.add_space(5.);
    setup_text(ui, tr("Источник восстановления", "Repair source"));
    ui.horizontal_wrapped(|ui| {
        for (title, automatic) in [
            (tr("Автоматически", "Automatic"), true),
            (tr("Вручную", "Manual"), false),
        ] {
            if repair_option(
                ui,
                ("source-mode", automatic),
                title,
                "",
                settings.automatic == automatic,
                148.,
            ) {
                settings.automatic = automatic;
            }
        }
    });
    if settings.automatic {
        ui.label(tr(
            "Источник по умолчанию — Windows Update.",
            "Default repair source is Windows Update.",
        ));
    } else {
        ui.horizontal_wrapped(|ui| {
            for (i, kind) in [
                DismSourceKind::Iso,
                DismSourceKind::WimEsd,
                DismSourceKind::Folder,
                DismSourceKind::WindowsUpdate,
            ]
            .into_iter()
            .enumerate()
            {
                if repair_option(
                    ui,
                    ("source-kind", i),
                    dism_kind_label(kind, ru),
                    "",
                    settings.source.kind == kind,
                    if kind == DismSourceKind::WindowsUpdate {
                        169.
                    } else {
                        145.
                    },
                ) && settings.source.kind != kind
                {
                    settings.source.kind = kind;
                    settings.source.path.clear();
                    settings.clear_source_selection();
                }
            }
        });
        if settings.source.kind != DismSourceKind::WindowsUpdate {
            if ui
                .add(
                    egui::TextEdit::singleline(&mut settings.source.path)
                        .hint_text(tr("Полный путь к источнику", "Full source path"))
                        .desired_width(f32::INFINITY),
                )
                .on_hover_text(settings.source.path.clone())
                .changed()
            {
                settings.clear_source_selection();
            }
            ui.horizontal_wrapped(|ui| {
                let title = tr("Выбрать источник", "Choose source");
                if repair_button(
                    ui,
                    tr("Выбрать", "Choose"),
                    Some(Icon::Folder),
                    satin::BRONZE,
                    !busy,
                )
                .clicked()
                {
                    let selected = if settings.source.kind == DismSourceKind::Folder {
                        crate::win_dialog::open_folder(title)
                    } else {
                        crate::win_dialog::open_repair_file(
                            &exe_dir(),
                            title,
                            settings.source.kind == DismSourceKind::Iso,
                            false,
                        )
                    };
                    if let crate::win_dialog::SavePick::Path(path) = selected {
                        settings.source.path = path.to_string_lossy().into_owned();
                        settings.clear_source_selection();
                    }
                }
                let request = CenterOp::DismSourceProbe(settings.source.clone());
                if repair_button(
                    ui,
                    tr("Определить", "Identify"),
                    Some(Icon::Search),
                    satin::CONTROL,
                    !busy && request.valid(),
                )
                .clicked()
                {
                    a.run = Some(request);
                }
                if repair_button(
                    ui,
                    tr("Копировать путь", "Copy path"),
                    Some(Icon::Copy),
                    satin::TOOL,
                    !settings.source.path.is_empty(),
                )
                .clicked()
                {
                    ui.ctx().copy_text(settings.source.path.clone());
                }
                if repair_button(
                    ui,
                    tr("Очистить", "Clear"),
                    Some(Icon::Clear),
                    satin::TOOL,
                    !settings.source.path.is_empty(),
                )
                .clicked()
                {
                    settings.source.path.clear();
                    settings.clear_source_selection();
                }
            });
            if let Some(value) = probe {
                let reason = field(value, "Reason");
                if !reason.is_empty() {
                    ui.label(dism_source_reason(reason, ru))
                        .on_hover_text(reason);
                }
                if !rows(value, "Candidates").is_empty() {
                    ui.collapsing(
                        tr("Найденные источники", "Discovered sources"),
                        |ui| {
                            for candidate in rows(value, "Candidates") {
                                let note = field(candidate, "Reason");
                                ui.label(format!(
                                    "{} · {} · {}",
                                    field(candidate, "Path"),
                                    dism_candidate_kind(field(candidate, "Kind"), ru),
                                    if note.is_empty() {
                                        dism_source_status(field(candidate, "Status"), ru)
                                    } else {
                                        dism_source_reason(note, ru)
                                    }
                                ))
                                .on_hover_text(note);
                            }
                        },
                    );
                }
                for item in rows(value, "Images") {
                    let candidate = field(item, "Candidate");
                    let Some(index) = source_image_index(item).filter(|_| !candidate.is_empty())
                    else {
                        continue;
                    };
                    let label = format!(
                        "{} · {} · {} · {} · {}",
                        candidate,
                        field(item, "Edition"),
                        field(item, "Version"),
                        format_args!("#{index}"),
                        dism_source_status(field(item, "Status"), ru)
                    );
                    let selected = settings.source.index == Some(index)
                        && settings.source.candidate.as_deref() == Some(candidate);
                    if repair_option(
                        ui,
                        ("source-image", candidate, index),
                        &label,
                        field(item, "Architecture"),
                        selected,
                        ui.available_width(),
                    ) {
                        settings.source.index = Some(index);
                        settings.source.candidate = Some(candidate.into());
                    }
                }
                if settings.source.index.is_none()
                    && settings.source.candidate.is_none()
                    && let Some(chosen) = selected_source_image(settings, value)
                        .filter(|image| status_allows_source(image))
                {
                    ui.label(format!(
                        "{} · {} · {} #{}",
                        tr("Автовыбор", "Automatic selection"),
                        field(chosen, "Edition"),
                        field(chosen, "Version"),
                        number(chosen, "Index").unwrap_or(0.0)
                    ));
                }
                if let Some(image) = inspected_source_image(settings, value) {
                    draw_source_comparison(ui, value, image, ru);
                }
            }
            repair_toggle(
                ui,
                "auto-index",
                tr(
                    "Автоматически подобрать индекс",
                    "Select image index automatically",
                ),
                &mut settings.auto_index,
                false,
            );
            repair_toggle(
                ui,
                "windows-update-fallback",
                tr(
                    "Разрешить Windows Update при необходимости",
                    "Allow Windows Update fallback",
                ),
                &mut settings.online_fallback,
                false,
            );
        }
    }
    repair_toggle(
        ui,
        "verify-dism",
        tr(
            "Выполнить контрольный ScanHealth",
            "Run ScanHealth after repair",
        ),
        &mut settings.verify_dism,
        false,
    );
    repair_toggle(
        ui,
        "verify-sfc",
        tr("Выполнить контрольный SFC", "Run SFC verification"),
        &mut settings.verify_sfc,
        false,
    );
}
fn draw_source_comparison(ui: &mut egui::Ui, source: &CenterJson, image: &CenterJson, ru: bool) {
    use crate::repair_center::{field, rows};
    let tr = |a, b| repair_extra_text(ru, a, b);
    egui::CollapsingHeader::new(tr("Совместимость источника","Source compatibility"))
        .default_open(true).show(ui,|ui| {
        let status = field(image, "Status");
        ui.label(dism_source_status(status, ru)).on_hover_text(status);
        let comparisons = rows(image, "Comparison");
        if comparisons.is_empty() {
            let reason = field(source, "Reason");
            if !reason.is_empty() {
                ui.label(dism_source_reason(reason, ru)).on_hover_text(reason);
            }
        } else {
            egui::Grid::new("dism-comparison-grid").num_columns(4).striped(true).show(ui,|ui| {
                for heading in [tr("Параметр","Parameter"),tr("Установлено","Installed"),tr("Источник","Source"),tr("Статус","Status")] {
                    ui.strong(heading);
                }
                ui.end_row();
                for row in comparisons {
                    let key=field(row,"Parameter");
                    ui.label(match key {
                        "Version"=>tr("Версия","Version"),
                        "Build"=>tr("Сборка","Build"),
                        "Revision"=>tr("Ревизия","Revision"),
                        "Edition"=>tr("Редакция","Edition"),
                        "Architecture"=>tr("Архитектура","Architecture"),
                        "Languages"=>tr("Языки","Languages"),
                        "Index"=>tr("Индекс","Index"),
                        "Source"=>tr("Источник","Source"),
                        "ComponentAvailability"=>tr("Наличие компонентов","Component availability"),
                        _=>key,
                    });
                    for key in ["Current","Source"] {
                        let value=field(row,key);
                        if !value.is_empty() {
                            ui.label(if field(row, "Parameter") == "Source" {
                                dism_candidate_kind(value, ru)
                            } else {
                                value
                            });
                        } else if let Some(n)=crate::repair_center::number(row,key) {
                            ui.label(n.to_string());
                        } else {
                            ui.label("—");
                        }
                    }
                    let status = field(row, "Status");
                    let label = if field(row, "Parameter") == "Revision" && status == "MATCH" {
                        tr("Подходит", "Suitable")
                    } else {
                        dism_source_status(status, ru)
                    };
                    ui.label(label).on_hover_text(status);
                    ui.end_row();
                }
            });
        }
        ui.label(tr("Метаданные помогают выбрать источник. Наличие каждого нужного компонента проверяет DISM.",
            "Metadata guides selection. DISM checks the availability of individual components."));
    });
}

fn dism_candidate_kind(kind: &str, ru: bool) -> &str {
    match kind {
        "WINDOWS_DIRECTORY" => repair_extra_text(ru, "Папка Windows", "Windows directory"),
        _ => kind,
    }
}

fn dism_source_status(code: &str, ru: bool) -> &'static str {
    let tr = |a, b| repair_extra_text(ru, a, b);
    match code {
        "MATCH" => tr("Совпадает", "Matches"),
        "MISMATCH" => tr("Различается", "Differs"),
        "OLDER" => tr("Источник старее", "Source is older"),
        "OBSERVED" => tr("Найдено", "Found"),
        "NOT_TESTED" => tr("Не проверено", "Not checked"),
        "COMPATIBLE" => tr("Совместим", "Compatible"),
        "POSSIBLY_COMPATIBLE" => tr("Возможно совместим", "Possibly compatible"),
        "INCOMPATIBLE" => tr("Несовместим", "Incompatible"),
        "UNSUPPORTED" => tr("Не поддерживается", "Unsupported"),
        "PARTIAL" => tr("Проверено частично", "Partially checked"),
        "PREPARATION_REQUIRED" => tr("Требуется подготовка WIM", "WIM preparation required"),
        _ => tr("Не подтверждено", "Unconfirmed"),
    }
}

fn dism_source_reason(code: &str, ru: bool) -> &'static str {
    let tr = |a, b| repair_extra_text(ru, a, b);
    match code {
        "METADATA_MATCH" => tr(
            "Сопоставление метаданных подтверждено.",
            "Metadata match confirmed.",
        ),
        "CHOOSE_IMAGE_INDEX" => tr(
            "Подходящих индексов несколько. Выбери нужный.",
            "Several image indexes match. Select one.",
        ),
        "SOURCE_COVERAGE_PARTIAL" => tr(
            "Часть источников не удалось проверить.",
            "Some sources could not be assessed.",
        ),
        "SOURCE_NOT_FOUND" => tr(
            "Подходящий файл в указанном расположении не найден.",
            "No suitable source file was found at the selected location.",
        ),
        "NO_COMPATIBLE_INDEX" => tr(
            "Совместимый индекс не подтверждён.",
            "No compatible index could be confirmed.",
        ),
        "SPLIT_IMAGE_NOT_DIRECT_REPAIR_SOURCE" => tr(
            "Разделённый SWM не поддерживается как прямой источник.",
            "Split SWM is unavailable as a direct repair source.",
        ),
        "SWM_EXPORT_UNAVAILABLE" => tr(
            "Эта версия DISM не подтвердила экспорт SWM. Выберите подходящий WIM или ESD.",
            "This DISM build did not confirm SWM export. Choose a matching WIM or ESD.",
        ),
        "SWM_CONVERT_TO_WIM" => tr(
            "Подтверждён набор SWM. Перед ремонтом будет подготовлен и проверен отдельный WIM.",
            "The SWM set was verified. An independent WIM is prepared and checked before repair.",
        ),
        "SWM_HEADER_INVALID"
        | "SWM_PARTS_INCOMPLETE"
        | "SWM_PARTS_MISMATCH"
        | "SWM_FIRST_PART_REQUIRED" => tr(
            "Не подтверждён полный комплект SWM. Выберите первую часть или другой источник.",
            "The complete SWM set was not verified. Choose its first part or another source.",
        ),
        "FOLDER_METADATA_UNVERIFIED" => tr(
            "Метаданные папки Windows не подтверждены.",
            "Windows directory metadata is unverified.",
        ),
        "WINDOWS_UPDATE" => "Windows Update",
        "INDEX_LIMIT" => tr(
            "Достигнут предел проверки индексов.",
            "Image index check limit reached.",
        ),
        _ => tr(
            "Не удалось подтвердить источник. Подробности в подсказке и журнале.",
            "The source could not be verified. See the tooltip and log.",
        ),
    }
}

fn dism_error_hint(raw: &str, ru: bool) -> Option<&'static str> {
    let lower = raw.to_ascii_lowercase();
    let tr = |a, b| repair_extra_text(ru, a, b);
    [
        (
            "0x800f081f",
            tr(
                "0x800F081F · DISM не нашёл исходные файлы.",
                "0x800F081F · DISM could not find source files.",
            ),
        ),
        (
            "0x800f0906",
            tr(
                "0x800F0906 · Не удалось получить исходные файлы.",
                "0x800F0906 · Source files could not be downloaded.",
            ),
        ),
        (
            "0x800f0915",
            tr(
                "0x800F0915 · DISM сообщает, что нужное содержимое недоступно.",
                "0x800F0915 · DISM reports unavailable repair content.",
            ),
        ),
        (
            "0x800f0831",
            tr(
                "0x800F0831 · DISM сообщает об ошибке хранилища CBS.",
                "0x800F0831 · DISM reports a CBS store error.",
            ),
        ),
        (
            "0x80073712",
            tr(
                "0x80073712 · DISM сообщает о повреждении хранилища компонентов.",
                "0x80073712 · DISM reports component store corruption.",
            ),
        ),
    ]
    .into_iter()
    .find_map(|(code, message)| lower.contains(code).then_some(message))
}
