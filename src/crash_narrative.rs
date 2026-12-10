//! A local explanation of an analyzed dump, shared by B6 and saved evidence.
use super::{
    AnalysisStatus, Confidence, DumpAnalysis, SymbolStatus, is_generic_module, module_stem,
};
use crate::deep_checks::json;

#[derive(Debug, PartialEq, Eq)]
pub struct Explanation {
    pub happened: String,
    pub cause: String,
    pub next: String,
    pub confidence: String,
    pub facts: Vec<String>,
    pub limits: Vec<String>,
    pub confirmed: bool,
    pub driver: Option<String>,
}

fn tr(ru: bool, russian: &'static str, english: &'static str) -> &'static str {
    if ru { russian } else { english }
}

impl DumpAnalysis {
    pub fn explain(&self, ru: bool) -> Explanation {
        let choose = |a, b| tr(ru, a, b);
        let code = self.bugcheck_code().filter(|c| *c != 0);
        let event = self.bugcheck.as_ref().filter(|b| b.code != 0);
        let date = event
            .map_or(self.dump.modified.as_str(), |b| b.time.as_str())
            .replace('T', " ");
        let black_screen_capture = code == Some(0x1B8);
        let confirmed = code.is_some() && !black_screen_capture;
        let conflict = data_conflicts(self);
        let symbols_incomplete = self.parsed.symbol_status() != SymbolStatus::Ok;
        let driver = if self.status == AnalysisStatus::Completed
            && !black_screen_capture
            && !conflict
            && !symbols_incomplete
            && matches!(self.confidence, Confidence::High | Confidence::Medium)
        {
            self.probable_module()
                .filter(|module| !is_generic_module(&module_stem(module)))
        } else {
            None
        };
        let description = match code {
            // Microsoft documents 0x1B8 as VIDEO_MINIPORT_BLACK_SCREEN_LIVEDUMP.
            Some(0x1B8) => choose(
                "Windows сохранила живой дамп графической подсистемы для сценария чёрного экрана. Код 0x1B8 фиксирует тип дампа.",
                "Windows captured a graphics live dump for a black-screen scenario. Code 0x1B8 identifies the dump type.",
            ),
            Some(0x133) => match if conflict {
                None
            } else {
                self.bugcheck_argument(0)
            } {
                Some(0) => choose(
                    "Windows остановилась: один высокоприоритетный обработчик ядра (DPC или ISR) превысил лимит времени.",
                    "Windows stopped because a single high-priority kernel routine (DPC or ISR) exceeded its time limit.",
                ),
                Some(1) => choose(
                    "Windows остановилась: ядро суммарно слишком долго выполняло высокоприоритетную работу (DISPATCH_LEVEL или выше).",
                    "Windows stopped after spending too long in total doing high-priority kernel work (DISPATCH_LEVEL or higher).",
                ),
                _ => choose(
                    "Windows остановилась из-за длительной задержки при выполнении высокоприоритетной работы ядра.",
                    "Windows stopped after a long delay in high-priority kernel work.",
                ),
            },
            Some(0x139) => choose(
                "Windows остановилась после обнаружения повреждённой структуры данных ядра.",
                "Windows stopped after detecting a corrupted kernel data structure.",
            ),
            Some(0x116) => choose(
                "Windows остановилась после неудачной попытки восстановить работу графики.",
                "Windows stopped after a failed attempt to recover the graphics subsystem.",
            ),
            Some(0x9f) => choose(
                "Windows остановилась во время операции управления питанием драйвера.",
                "Windows stopped during a driver power-management operation.",
            ),
            Some(0x1a | 0x4e | 0x12b) => choose(
                "Windows остановилась после обнаружения ошибки в работе с памятью.",
                "Windows stopped after detecting a memory-management error.",
            ),
            Some(0x124) => choose(
                "Windows зарегистрировала неисправимую аппаратную ошибку WHEA.",
                "Windows reported an uncorrectable WHEA hardware error.",
            ),
            Some(_) => choose(
                "Зарегистрирована остановка Windows. Для этого кода локального объяснения пока нет.",
                "Windows recorded a stop error. A local explanation is unavailable for this code.",
            ),
            None => choose(
                "Обнаружен дамп. Код остановки Windows не подтверждён.",
                "A dump was found. The Windows stop code could not be confirmed.",
            ),
        };
        let happened = if date.is_empty() {
            description.into()
        } else {
            format!("{date} · {description}")
        };
        let mut facts = vec![format!("{} {}", choose("Дамп", "Dump"), self.dump.name)];
        if confirmed {
            facts.push(choose("Сбой подтверждён", "Crash confirmed").into());
        }
        if let Some(code) = code {
            facts.push(if black_screen_capture {
                format!("LiveKernelEvent 0x{code:X}")
            } else {
                format!("BugCheck 0x{code:X}")
            });
        }
        if event.is_none() && !date.is_empty() {
            facts.push(
                choose(
                    "Показано время записи файла дампа.",
                    "The time shown is the dump file timestamp.",
                )
                .into(),
            );
        }
        let cause = if let Some(module) = &driver {
            let mut title = format!("{} {module}", choose("Вероятный драйвер", "Likely driver"));
            let r = self
                .resolution
                .as_ref()
                .filter(|r| module_stem(&r.module) == module_stem(module));
            let m = self
                .module_info
                .as_ref()
                .filter(|m| module_stem(&m.module) == module_stem(module));
            let company = r
                .map(|r| r.company.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| m.map(|m| m.company.as_str()).filter(|s| !s.is_empty()));
            let version = r
                .map(|r| r.file_version.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| m.map(|m| m.file_version.as_str()).filter(|s| !s.is_empty()));
            if let Some(device) = r
                .and_then(|r| r.devices.first())
                .filter(|d| !d.name.is_empty())
            {
                title.push_str(&format!(" · {}", device.name));
            }
            if let Some(company) = company {
                title.push_str(&format!(" · {company}"));
            }
            if let Some(version) = version {
                title.push_str(&format!(" · {version}"));
            }
            facts.push(choose(
                "Вывод WinDbg связывает драйвер со сбоем по полям анализа. Связанные события и сведения о драйвере приведены ниже.",
                "WinDbg analysis fields point to the driver. Related events and driver information appear below.",
            ).into());
            title
        } else {
            choose(
                "Конкретный драйвер определить не удалось.",
                "A specific driver could not be identified.",
            )
            .into()
        };
        let mut limits = vec![];
        if self.parsed.symbol_status() == SymbolStatus::Failed {
            limits.push(choose(
                "Отладчик не подтвердил символы ядра. nt_wrong_symbols обозначает ограничение разбора, виновный модуль по этому признаку определить нельзя.",
                "The debugger could not verify kernel symbols. nt_wrong_symbols is an analysis limitation and does not identify a failing module.",
            ).into());
        } else if symbols_incomplete {
            limits.push(choose("В анализе неполные символы.", "Symbols are incomplete.").into());
        }
        if conflict {
            limits.push(
                choose(
                    "Код или параметры BugCheck в дампе и событии расходятся.",
                    "The dump and the event disagree on the stop code or parameters.",
                )
                .into(),
            );
        }
        match &self.status {
            AnalysisStatus::Completed => {}
            AnalysisStatus::Failed(message) => limits.push(format!(
                "{} · {message}",
                choose("cdb завершился с ошибкой", "cdb failed")
            )),
            AnalysisStatus::TimedOut => limits
                .push(choose("cdb не завершился за отведённое время.", "cdb timed out.").into()),
            AnalysisStatus::Cancelled => limits.push(
                choose(
                    "Анализ остановлен. Доступен частичный результат.",
                    "Analysis stopped. Partial results are available.",
                )
                .into(),
            ),
            AnalysisStatus::NotRun => {
                limits.push(choose("Анализ ещё не выполнен.", "The analysis has not run.").into())
            }
        }
        if code == Some(0x133) && self.bugcheck_argument(0).is_none() {
            limits.push(
                choose(
                    "Первый параметр 0x133 недоступен.",
                    "The first 0x133 argument is unavailable.",
                )
                .into(),
            );
        }
        if driver.is_none() && self.parsed.implicated_module().is_some() {
            limits.push(choose(
                "Модуль в стеке показывает контекст выполнения. Для вывода о причине нужны дополнительные признаки.",
                "A stack frame gives execution context. Attribution requires additional evidence.",
            ).into());
        }
        let next = if symbols_incomplete {
            choose(
                "Проверь загрузку символов Microsoft и повтори анализ.",
                "Check that Microsoft symbols load, then run the analysis again.",
            )
            .into()
        } else if conflict {
            choose(
                "Сверь имя дампа и запись BugCheck для этого перезапуска.",
                "Match the dump filename with the BugCheck event for this restart.",
            )
            .into()
        } else if self.status != AnalysisStatus::Completed {
            choose(
                "Открой журнал cdb и проверь доступность файла дампа.",
                "Open the cdb log and check that the dump file is accessible.",
            )
            .into()
        } else if let Some(driver) = &driver {
            let device = self
                .software_owner()
                .filter(|(_, proven)| *proven)
                .map_or_else(|| driver.clone(), |(name, _)| format!("{driver} ({name})"));
            if ru {
                format!("Сверь версию {device} и события его устройства перед сбоем.")
            } else {
                format!(
                    "Check the version of {device} and its device events just before the crash."
                )
            }
        } else if self.memory_test_recommended {
            choose(
                "Проверь память из-за признаков повреждения данных в дампе.",
                "Test memory because the dump shows data corruption.",
            )
            .into()
        } else if code == Some(0x133) {
            choose(
                "Сверь системный журнал за минуты до сбоя и сравни стек с другими дампами 0x133.",
                "Review system events just before the crash and compare the stack with other 0x133 dumps.",
            ).into()
        } else if code == Some(0x124) {
            choose(
                "Открой запись WHEA соответствующего сбоя и уточни источник ошибки.",
                "Inspect the WHEA record for this crash to identify the error source.",
            )
            .into()
        } else {
            choose(
                "Сверь время сбоя с системным журналом Windows.",
                "Match the stop time with the Windows System log.",
            )
            .into()
        };
        let confidence = match (driver.is_some(), self.confidence) {
            (true, Confidence::High) => choose("Высокая", "High"),
            (true, _) => choose("Средняя", "Medium"),
            (false, Confidence::Low | Confidence::ParserIncomplete) => choose("Низкая", "Low"),
            _ => choose("Недостаточно данных", "Insufficient evidence"),
        };
        Explanation {
            happened,
            cause,
            next,
            confidence: confidence.into(),
            facts,
            limits,
            confirmed,
            driver,
        }
    }
}

fn data_conflicts(a: &DumpAnalysis) -> bool {
    let (Some(event), Some(code)) = (&a.bugcheck, a.parsed.bugcheck_code) else {
        return false;
    };
    event.code != code
        || a.parsed
            .bugcheck_arguments
            .iter()
            .zip(&event.params)
            .any(|(dump, event)| {
                dump.as_deref()
                    .and_then(super::hex_argument)
                    .is_some_and(|d| d != *event)
            })
}

impl Explanation {
    pub fn to_json(&self) -> String {
        let list = |items: &[String]| {
            items
                .iter()
                .map(|s| json::string(s))
                .collect::<Vec<_>>()
                .join(",")
        };
        format!(
            "{{\"confirmed\":{},\"happened\":{},\"cause\":{},\"confidence\":{},\"next\":{},\"driver\":{},\"facts\":[{}],\"limits\":[{}]}}",
            self.confirmed,
            json::string(&self.happened),
            json::string(&self.cause),
            json::string(&self.confidence),
            json::string(&self.next),
            self.driver
                .as_deref()
                .map(json::string)
                .unwrap_or_else(|| "null".into()),
            list(&self.facts),
            list(&self.limits)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crash_dump::{BugcheckEvent, BugcheckSource, DumpFile, DumpKind};

    fn analyzed(raw: &str, event: Option<(u32, Vec<u64>)>, status: AnalysisStatus) -> DumpAnalysis {
        DumpAnalysis::build(
            DumpFile {
                name: "112326-6796-01.dmp".into(),
                path: "test.dmp".into(),
                size: 4096,
                modified: "2026-11-23T23:37:00".into(),
                kind: DumpKind::Mini,
            },
            event.map(|(code, params)| BugcheckEvent {
                time: "2026-11-23T23:36:00".into(),
                boot: String::new(),
                source: BugcheckSource::Wer1001,
                code,
                params,
                dump_path: None,
            }),
            status,
            raw.into(),
            None,
        )
    }

    #[test]
    fn graphics_live_dump_with_wrong_symbols_does_not_assign_a_driver_or_confirm_bsod() {
        let dump = analyzed(
            "VIDEO_MINIPORT_BLACK_SCREEN_LIVEDUMP (1b8)\nBUGCHECK_CODE: 1b8\nMODULE_NAME: nt_wrong_symbols\nFAILURE_BUCKET_ID: WRONG_SYMBOLS_X64_nt_wrong_symbols",
            None,
            AnalysisStatus::Completed,
        );
        assert_eq!(dump.parsed.symbol_status(), SymbolStatus::Failed);
        for ru in [true, false] {
            let output = dump.explain(ru);
            assert!(output.happened.contains("0x1B8"));
            assert!(!output.confirmed);
            assert!(output.driver.is_none());
            assert!(output.limits.iter().any(|v| v.contains("nt_wrong_symbols")));
        }
    }

    #[test]
    fn watchdog_without_arg1_keeps_general_explanation_and_checks_symbols_first() {
        let a = analyzed(
            "BUGCHECK_CODE: 133\nBUGCHECK_P2: 0\nPROCESS_NAME: System\nMODULE_NAME: nt\nIMAGE_NAME: ntoskrnl.exe\nKernel symbols are wrong",
            Some((0x133, vec![])),
            AnalysisStatus::Completed,
        );
        let result = a.explain(true);
        assert!(result.confirmed);
        assert!(result.happened.contains("2026-11-23 23:36"));
        assert!(result.happened.contains("длительной задержки"));
        assert_eq!(a.bugcheck_argument(0), None);
        assert!(result.cause.contains("определить не удалось"));
        assert!(result.next.contains("символов Microsoft"));
        assert!(!a.memory_test_recommended);
        let json = super::super::summary_json(&a, None, "analysis.txt");
        assert!(
            crate::deep_checks::json::parse(&json)
                .unwrap()
                .get("explanation")
                .is_some()
        );
    }

    #[test]
    fn watchdog_args_and_driver_attribution_require_valid_context() {
        for (arg, phrase) in [("0", "single high-priority"), ("1", "in total")] {
            let raw = format!(
                "DPC_WATCHDOG_VIOLATION (133)\nArg1: {arg}, description\nSTACK_TEXT:\naddr : example+0x1\n\nMODULE_NAME: example"
            );
            let a = analyzed(&raw, None, AnalysisStatus::Completed);
            assert!(a.explain(false).happened.contains(phrase));
            assert!(
                a.explain(false).driver.is_none(),
                "a stack frame is insufficient"
            );
            let raw = format!(
                "{raw}\nIMAGE_NAME: example.sys\nFAILURE_BUCKET_ID: 0x133_IMAGE_example.sys"
            );
            let b = analyzed(&raw, None, AnalysisStatus::Completed);
            assert_eq!(b.explain(false).driver.as_deref(), Some("example.sys"));
        }
    }

    #[test]
    fn unknown_or_incomplete_dump_never_invents_a_stop_mechanism() {
        let a = analyzed("", None, AnalysisStatus::Failed("access denied".into()));
        assert!(!a.explain(true).confirmed);
        assert!(
            a.explain(true)
                .limits
                .iter()
                .any(|s| s.contains("access denied"))
        );
        let b = analyzed("BUGCHECK_CODE: dead", None, AnalysisStatus::Completed);
        assert!(b.explain(false).confirmed);
        assert!(b.explain(false).happened.contains("unavailable"));
    }
}
