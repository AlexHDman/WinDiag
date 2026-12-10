//! Correlation of existing A5 evidence with current, read-only observations.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::inventory::{
    EventRecord, FileState, Observations, Service, is_defender, recognized_crypto_component,
    vendor_of_component,
};
use super::{AuditItem, Evidence, EvidenceKind, RawAudit, RawDevice, Severity, file_name};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DeviceCondition {
    MissingDriver,
    DeviceError,
    DriverLoadFailed,
    SignatureProblem,
    GenericDriver,
    CompatibleAlternative,
    PackageConflict,
    OrphanedDriver,
    NotPresent,
    Disabled,
    Ok,
    #[default]
    Unknown,
}

impl DeviceCondition {
    pub fn label(self, ru: bool) -> &'static str {
        match (self, ru) {
            (Self::MissingDriver, true) => "Драйвер отсутствует",
            (Self::MissingDriver, false) => "Driver missing",
            (Self::DeviceError, true) => "Ошибка устройства",
            (Self::DeviceError, false) => "Device error",
            (Self::DriverLoadFailed, true) => "Ошибка загрузки драйвера",
            (Self::DriverLoadFailed, false) => "Driver failed to load",
            (Self::SignatureProblem, true) => "Проблема подписи",
            (Self::SignatureProblem, false) => "Signature problem",
            (Self::GenericDriver, true) => "Базовый драйвер",
            (Self::GenericDriver, false) => "Generic driver",
            (Self::CompatibleAlternative, true) => "Совместимый пакет",
            (Self::CompatibleAlternative, false) => "Compatible alternative",
            (Self::PackageConflict, true) => "Неоднозначное сопоставление пакета",
            (Self::PackageConflict, false) => "Package mapping conflict",
            (Self::OrphanedDriver, true) => "Отсутствует файл драйвера",
            (Self::OrphanedDriver, false) => "Driver file missing",
            (Self::NotPresent, true) => "Устройство отсутствует",
            (Self::NotPresent, false) => "Device not present",
            (Self::Disabled, true) => "Отключено",
            (Self::Disabled, false) => "Disabled",
            (Self::Ok, true) => "Исправно по доступной проверке",
            (Self::Ok, false) => "Healthy in the available checks",
            (Self::Unknown, true) => "Недостаточно данных",
            (Self::Unknown, false) => "Insufficient data",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct DeviceAssessment {
    pub inventory_index: usize,
    pub states: Vec<DeviceCondition>,
    pub origin: &'static str,
    pub severity: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Category {
    Protection,
    Crypto,
    Network,
    Residual,
    System,
}

impl Category {
    pub fn label(self, ru: bool) -> &'static str {
        match (self, ru) {
            (Self::Protection, true) => "Защитное ПО",
            (Self::Protection, false) => "Security software",
            (Self::Crypto, true) => "Криптопровайдеры и TLS",
            (Self::Crypto, false) => "Cryptography and TLS",
            (Self::Network, true) => "Сетевые компоненты",
            (Self::Network, false) => "Network components",
            (Self::Residual, true) => "Службы и драйверы",
            (Self::Residual, false) => "Services and drivers",
            (Self::System, true) => "Системные компоненты",
            (Self::System, false) => "System components",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Confidence {
    Confirmed,
    Probable,
    Possible,
    InsufficientData,
}

impl Confidence {
    pub fn label(self, ru: bool) -> &'static str {
        match (self, ru) {
            (Self::Confirmed, true) => "Подтверждено",
            (Self::Confirmed, false) => "Confirmed",
            (Self::Probable, true) => "Вероятно",
            (Self::Probable, false) => "Probable",
            (Self::Possible, true) => "Возможно",
            (Self::Possible, false) => "Possible",
            (Self::InsufficientData, true) => "Недостаточно данных",
            (Self::InsufficientData, false) => "Insufficient data",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Timing {
    Current,
    Observed,
    Historical,
    Unknown,
}

impl Timing {
    pub fn label(self, ru: bool) -> &'static str {
        match (self, ru) {
            (Self::Current, true) => "Актуально",
            (Self::Current, false) => "Current",
            (Self::Observed, true) => "Зарегистрировано в журнале",
            (Self::Observed, false) => "Recorded in the event log",
            (Self::Historical, true) => "История",
            (Self::Historical, false) => "Historical",
            (Self::Unknown, true) => "Текущее состояние неизвестно",
            (Self::Unknown, false) => "Current state unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Finding {
    pub rule_id: &'static str,
    pub category: Category,
    pub severity: &'static str,
    pub confidence: Confidence,
    pub timing: Timing,
    pub component: String,
    pub manufacturer: String,
    pub version: String,
    pub path: String,
    pub process: String,
    pub source: String,
    pub event_ids: Vec<u32>,
    pub codes: Vec<String>,
    pub count: usize,
    pub first_seen: String,
    pub last_seen: String,
    /// Zero-based indexes into the one lossless observations.events array.
    pub evidence: Vec<usize>,
    pub explanation: &'static str,
    pub explanation_en: &'static str,
    pub recommendation: &'static str,
    pub recommendation_en: &'static str,
}

impl Finding {
    fn new(
        rule_id: &'static str,
        category: Category,
        severity: &'static str,
        confidence: Confidence,
        timing: Timing,
        component: &str,
        source: &str,
    ) -> Self {
        let (explanation, explanation_en, recommendation, recommendation_en) = match rule_id {
            "A5-AV-OVERLAP" => (
                "Одновременно сообщают об активной защите несколько движков. Влияние на работу системы требует проверки.",
                "Multiple engines report active protection. Any impact on system operation requires verification.",
                "Сверить режимы в интерфейсах продуктов и в Безопасности Windows.",
                "Compare protection modes in each product and Windows Security.",
            ),
            "A5-AV-REGISTRATION-IMAGE" => (
                "Исполняемый файл в регистрации антивируса отсутствует. Регистрация могла сохраниться после удаления продукта.",
                "The executable in an antivirus registration is missing. The registration may remain after removal.",
                "Уточнить состояние продукта по его интерфейсу и установленным службам.",
                "Confirm product state in its own interface and installed services.",
            ),
            "A5-SERVICE-IMAGE" | "A5-SERVICE-DLL" => (
                "Файл, указанный в регистрации компонента, отсутствует на локальном томе.",
                "The file specified by the component registration is missing on a local volume.",
                "Сверить путь, журнал SCM и установленный продукт перед любым исправлением.",
                "Review the path, SCM events and installed product before any repair.",
            ),
            "A5-SERVICE-PATH" => (
                "Путь компонента неоднозначен или содержит неподдерживаемый формат.",
                "The component path is ambiguous or has an unsupported format.",
                "Проверить значение в свойствах службы и подтвердить действительный файл.",
                "Check the service configuration and confirm the actual module.",
            ),
            "A5-FILTER-REFERENCE" => (
                "Есть точная привязка к отсутствующей службе или файлу фильтра.",
                "An exact binding points to a missing service or filter image.",
                "Проверить источник привязки и состояние указанного компонента.",
                "Review the source binding and the referenced component.",
            ),
            "A5-CI-BLOCK" => (
                "Code Integrity зарегистрировал блокировку указанного образа.",
                "Code Integrity recorded a block for this image.",
                "Сверить путь, процесс и политику подписи по журналу Code Integrity.",
                "Check image path, process and signing policy in Code Integrity.",
            ),
            "A5-CI-IMAGE" => (
                "Code Integrity зарегистрировал ошибку проверки образа.",
                "Code Integrity recorded an image verification error.",
                "Проверить сведения образа и состояние связанной службы или устройства.",
                "Inspect the image and the associated service or device.",
            ),
            "A5-NDIS-EVENT" => (
                "NDIS зарегистрировал событие сетевого компонента. Текущая неисправность отдельно проверяется по PnP и привязкам.",
                "NDIS recorded a network component event. Current faults are checked separately through PnP and bindings.",
                "Сверить контекст события, привязку и текущее состояние адаптера.",
                "Check the event context, binding and current adapter state.",
            ),
            "A5-TLS-EVENT" => (
                "Schannel зарегистрировал ошибку TLS. Связь с конкретным криптопровайдером не подтверждена.",
                "Schannel recorded a TLS failure. The affected cryptographic provider is unconfirmed.",
                "Сверить код TLS, время и клиентский процесс.",
                "Match the TLS code, time and client process.",
            ),
            "A5-CSP-IMAGE" => (
                "Файл зарегистрированного криптопровайдера отсутствует.",
                "The registered cryptographic provider image is missing.",
                "Уточнить версию поставщика и состояние библиотеки без доступа к ключам.",
                "Verify provider version and library state without accessing keys.",
            ),
            _ => (
                "SCM зарегистрировал ошибку компонента. Причина общесистемного сбоя не установлена.",
                "SCM recorded a component failure. The cause of any system-wide failure is unconfirmed.",
                "Сверить код, время, тип запуска, зависимость и текущее состояние.",
                "Check the code, time, start mode, dependency and current status.",
            ),
        };
        Self {
            rule_id,
            category,
            severity,
            confidence,
            timing,
            component: component.into(),
            manufacturer: String::new(),
            version: String::new(),
            path: String::new(),
            process: String::new(),
            source: source.into(),
            event_ids: Vec::new(),
            codes: Vec::new(),
            count: 1,
            first_seen: String::new(),
            last_seen: String::new(),
            evidence: Vec::new(),
            explanation,
            explanation_en,
            recommendation,
            recommendation_en,
        }
    }

    fn with_service(&mut self, service: &Service) {
        self.manufacturer = vendor_of_component(&service.publisher, &service.display_name);
        self.version.clone_from(&service.version);
        self.path.clone_from(&service.path);
    }

    fn add_event(&mut self, index: usize, record: &EventRecord, code: String) {
        if !self.evidence.is_empty() && self.evidence.last() == Some(&index) {
            return;
        }
        self.evidence.push(index);
        self.count = self.evidence.len();
        if !self.event_ids.contains(&record.id) {
            self.event_ids.push(record.id);
        }
        if !code.is_empty() && !self.codes.contains(&code) {
            self.codes.push(code);
        }
        if !record.time.is_empty() && (self.first_seen.is_empty() || record.time < self.first_seen)
        {
            self.first_seen.clone_from(&record.time);
        }
        if record.time > self.last_seen {
            self.last_seen.clone_from(&record.time);
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Analysis {
    pub devices: Vec<DeviceAssessment>,
    pub findings: Vec<Finding>,
    pub observations: Observations,
}

impl Analysis {
    pub fn software_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.timing == Timing::Current)
            .count()
    }
}

pub fn absent(device: &RawDevice) -> bool {
    device.properties.present == Some(false)
        || device.error_code == Some(45)
        || device.pnp_source == "CfgMgr32.NOT_PRESENT"
}

fn assess_device(
    inventory_index: usize,
    device: &RawDevice,
    item: Option<&AuditItem>,
    service: Option<&Service>,
) -> DeviceAssessment {
    let evidence = |kind: EvidenceKind, confirmed: bool| {
        item.is_some_and(|item| {
            item.evidence
                .iter()
                .any(|e| e.kind == kind && (!confirmed || e.severity > Severity::Incomplete))
        })
    };
    let primary = if absent(device) {
        DeviceCondition::NotPresent
    } else {
        match device.error_code {
            Some(0) => DeviceCondition::Ok,
            Some(22) => DeviceCondition::Disabled,
            Some(28) => DeviceCondition::MissingDriver,
            Some(24) | None => DeviceCondition::Unknown,
            _ => DeviceCondition::DeviceError,
        }
    };
    let generic = evidence(EvidenceKind::BasicDriver, false);
    let mut states = vec![primary];
    let mut severity = item.map_or(Severity::Incomplete, |item| item.status);
    if primary == DeviceCondition::NotPresent {
        severity = Severity::Ok;
    } else if primary != DeviceCondition::Disabled {
        let confirmed_load = item.is_some_and(|item| {
            item.evidence.iter().any(|e| {
                matches!(
                    e.kind,
                    EvidenceKind::DeviceLoadFailure | EvidenceKind::BootDriverLoadFailure
                ) && e.severity == Severity::Problem
            })
        });
        if confirmed_load {
            states.push(DeviceCondition::DriverLoadFailed);
        }
        if evidence(EvidenceKind::Unsigned, true) || matches!(device.error_code, Some(52)) {
            states.push(DeviceCondition::SignatureProblem);
        }
        if generic {
            states.push(DeviceCondition::GenericDriver);
        }
        if evidence(EvidenceKind::PackageMapping, false) {
            states.push(DeviceCondition::PackageConflict);
        }
        if service.is_some_and(|s| s.kind == "driver" && s.path_state == FileState::Missing) {
            states.push(DeviceCondition::OrphanedDriver);
            severity = severity.max(Severity::Warning);
        }
        if states.len() > 1 && primary == DeviceCondition::Ok {
            states.remove(0);
        }
    }
    DeviceAssessment {
        inventory_index,
        states,
        origin: if generic {
            "GENERIC"
        } else if device.provider.eq_ignore_ascii_case("Microsoft")
            || device
                .provider
                .eq_ignore_ascii_case("Microsoft Corporation")
        {
            "MICROSOFT"
        } else if device.provider.is_empty() {
            "UNKNOWN"
        } else {
            "VENDOR"
        },
        severity: severity.code(),
    }
}

fn reference_category(references: &[&super::inventory::Reference]) -> Category {
    if references.iter().any(|r| r.kind == "NDIS") {
        Category::Network
    } else {
        Category::System
    }
}

fn component_category(service: &Service, references: &[&super::inventory::Reference]) -> Category {
    if recognized_crypto_component(&service.path)
        || service.name.eq_ignore_ascii_case("itcspe")
        || service.display_name.to_lowercase().contains("vipnet csp")
        || service
            .display_name
            .to_lowercase()
            .contains("cryptopro csp")
    {
        Category::Crypto
    } else if !references.is_empty() {
        reference_category(references)
    } else {
        Category::Residual
    }
}

pub fn correlate(raw: &RawAudit, items: &[AuditItem], inactive: &[Evidence]) -> Analysis {
    let obs = &raw.observations;
    let services: BTreeMap<_, _> = obs
        .services
        .iter()
        .map(|s| (s.name.to_ascii_lowercase(), s))
        .collect();
    let mut refs: BTreeMap<String, Vec<_>> = BTreeMap::new();
    for r in &obs.references {
        if !r.service.is_empty() {
            refs.entry(r.service.to_ascii_lowercase())
                .or_default()
                .push(r);
        }
    }
    let mut by_device = BTreeMap::<String, &AuditItem>::new();
    for item in items.iter().filter(|d| !d.pnp_id.is_empty()) {
        by_device
            .entry(item.pnp_id.to_ascii_lowercase())
            .and_modify(|other| {
                if item.status > other.status {
                    *other = item;
                }
            })
            .or_insert(item);
    }
    let devices = raw
        .devices
        .iter()
        .enumerate()
        .map(|(i, dev)| {
            assess_device(
                i,
                dev,
                by_device.get(&dev.pnp_id.to_ascii_lowercase()).copied(),
                services.get(&dev.service.to_ascii_lowercase()).copied(),
            )
        })
        .collect();
    let mut active = BTreeMap::new();
    let mut findings = Vec::new();
    for p in &obs.protection {
        let on = if p.source.starts_with("Get-MpComputerStatus") {
            p.mode.eq_ignore_ascii_case("Normal") && p.realtime == Some(true)
        } else {
            // WSC states apply to products. Defender uses the stricter
            // operating mode + realtime conjunction from its own API.
            p.source.starts_with("Windows Security Center")
                && p.state == "ON"
                && !is_defender(&p.name)
        };
        if on && !p.name.trim().is_empty() {
            active.insert(p.name.trim().to_lowercase(), &p.name);
        }
        if p.component_state == FileState::Missing
            && p.source == "SecurityCenter2"
            && !is_defender(&p.name)
            && !obs.protection.iter().any(|other| {
                other.name.eq_ignore_ascii_case(&p.name)
                    && other.source.starts_with("Windows Security Center")
                    && other.state == "ON"
            })
        {
            let mut f = Finding::new(
                "A5-AV-REGISTRATION-IMAGE",
                Category::Protection,
                "WARNING",
                Confidence::Probable,
                Timing::Current,
                &p.name,
                &p.source,
            );
            f.path.clone_from(&p.component_path);
            f.manufacturer = vendor_of_component("", &p.name);
            findings.push(f);
        }
    }
    if active.len() > 1 {
        findings.push(Finding::new(
            "A5-AV-OVERLAP",
            Category::Protection,
            "WARNING",
            Confidence::Probable,
            Timing::Current,
            &active
                .into_values()
                .cloned()
                .collect::<Vec<_>>()
                .join(" / "),
            "Windows Security Center / Get-MpComputerStatus",
        ));
    }
    for p in &obs.crypto {
        if p.path_state == FileState::Missing {
            let mut f = Finding::new(
                "A5-CSP-IMAGE",
                Category::Crypto,
                "WARNING",
                Confidence::Confirmed,
                Timing::Current,
                &p.name,
                &p.source,
            );
            f.path.clone_from(&p.path);
            f.version.clone_from(&p.version);
            f.manufacturer = vendor_of_component(&p.publisher, &p.name);
            findings.push(f);
        }
    }

    let mut missing: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (key, service) in &services {
        let references = refs.get(key).map_or(&[][..], Vec::as_slice);
        let category = component_category(service, references);
        for (rule, path, state) in [
            ("A5-SERVICE-IMAGE", &service.path, service.path_state),
            ("A5-SERVICE-DLL", &service.service_dll, service.dll_state),
        ] {
            if state != FileState::Missing {
                continue;
            }
            let mut f = Finding::new(
                rule,
                category,
                if service.disabled() || service.on_demand() {
                    "WARNING"
                } else {
                    "PROBLEM"
                },
                Confidence::Confirmed,
                Timing::Current,
                &service.name,
                &service.source,
            );
            f.with_service(service);
            f.path.clone_from(path);
            f.codes.push("WIN32_FILE_NOT_FOUND".into());
            missing.entry(key.clone()).or_default().push(findings.len());
            findings.push(f);
        }
    }

    let mut checked = BTreeSet::new();
    for (service, references) in &refs {
        let missing_file = services
            .get(service)
            .is_some_and(|s| s.path_state == FileState::Missing);
        let registered = references
            .iter()
            .any(|r| r.service_registered == Some(true));
        let missing_registration = !registered
            && !services.contains_key(service)
            && references
                .iter()
                .any(|r| r.service_registered == Some(false));
        if (missing_file || missing_registration)
            && references.iter().any(|r| r.enabled != Some(false))
        {
            let item = references[0];
            if !checked.insert((reference_category(references) as u8, service)) {
                continue;
            }
            let mut f = Finding::new(
                "A5-FILTER-REFERENCE",
                reference_category(references),
                "WARNING",
                Confidence::Confirmed,
                Timing::Current,
                &item.service,
                &item.source,
            );
            if let Some(s) = services.get(service) {
                f.with_service(s);
            }
            f.codes.push(if missing_registration {
                "SERVICE_NOT_REGISTERED".into()
            } else {
                "WIN32_FILE_NOT_FOUND".into()
            });
            findings.push(f);
        }
    }

    let mut by_display = BTreeMap::new();
    for s in &obs.services {
        if !s.display_name.is_empty() {
            let key = s.display_name.to_lowercase();
            by_display
                .entry(key)
                .and_modify(|value| *value = None)
                .or_insert(Some(s));
        }
    }
    let mut grouped: BTreeMap<_, usize> = BTreeMap::new();
    let mut seen_records = BTreeSet::new();
    for (i, record) in obs.events.iter().enumerate() {
        if let Some(id) = record.record_id
            && !seen_records.insert((record.log.as_str(), id))
        {
            continue;
        }
        let event = record.event();
        let recent = crate::diag_state::recent(&record.time, &raw.generated);
        let mut code = record.code();
        let groups = match record.tag.as_str() {
            "SCM7026" => record
                .props
                .iter()
                .flat_map(|p| p.split(|c: char| c.is_whitespace() || c == ','))
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
                .collect(),
            "SCM7000" | "SCMERR" => vec![crate::events::scm_service(&event).0],
            _ => Vec::new(),
        };
        {
            let mut attach = |mut f: Finding, context: &str, code: &str| {
                let key = (
                    f.rule_id,
                    record.id,
                    f.component.to_lowercase(),
                    f.path.to_lowercase(),
                    context.to_lowercase(),
                    code.to_lowercase(),
                );
                if let Some(&idx) = grouped.get(&key) {
                    let old: &mut Finding = &mut findings[idx];
                    old.add_event(i, record, code.into());
                    if f.timing == Timing::Current || (old.timing == Timing::Historical && recent) {
                        old.timing = f.timing;
                        old.severity = f.severity;
                    }
                } else {
                    f.add_event(i, record, code.into());
                    grouped.insert(key, findings.len());
                    findings.push(f);
                }
            };

            match record.tag.as_str() {
                "CI" => {
                    let (process, image) = crate::events::ci_paths(&event);
                    let image = if image.is_empty() {
                        record
                            .props
                            .iter()
                            .find(|s| {
                                let s = s.to_ascii_lowercase();
                                s.ends_with(".sys") || s.ends_with(".dll")
                            })
                            .cloned()
                            .unwrap_or_default()
                    } else {
                        image
                    };
                    let crypto = recognized_crypto_component(&image);
                    let service = services
                        .values()
                        .find(|s| !s.path.is_empty() && s.path.eq_ignore_ascii_case(&image));
                    let category = if crypto {
                        Category::Crypto
                    } else if let Some(s) = service {
                        component_category(
                            s,
                            refs.get(&s.name.to_ascii_lowercase())
                                .map_or(&[], Vec::as_slice),
                        )
                    } else {
                        Category::System
                    };
                    let blocking = matches!(record.id, 3033 | 3063 | 3077);
                    let timing = if record.time.is_empty() {
                        Timing::Unknown
                    } else if !recent {
                        Timing::Historical
                    } else {
                        Timing::Observed
                    };
                    let mut f = Finding::new(
                        if blocking {
                            "A5-CI-BLOCK"
                        } else {
                            "A5-CI-IMAGE"
                        },
                        category,
                        if blocking && timing == Timing::Observed {
                            "PROBLEM"
                        } else {
                            "INFO"
                        },
                        if image.is_empty() {
                            Confidence::InsufficientData
                        } else {
                            Confidence::Confirmed
                        },
                        timing,
                        &file_name(&image),
                        &record.provider,
                    );
                    f.path = image;
                    f.process.clone_from(&process);
                    if let Some(s) = service {
                        f.manufacturer = vendor_of_component(&s.publisher, &s.display_name);
                        f.version.clone_from(&s.version);
                    }
                    attach(f, &process, &code);
                }
                "NDIS" if matches!(record.level, 1..=3) => {
                    let identity = record
                        .data
                        .iter()
                        .filter(|(k, _)| {
                            [
                                "ComponentId",
                                "ServiceName",
                                "InterfaceDescription",
                                "MiniportName",
                            ]
                            .iter()
                            .any(|m| k.eq_ignore_ascii_case(m))
                        })
                        .map(|(_, value)| value.as_str())
                        .find(|name| !name.is_empty())
                        .unwrap_or_default();
                    attach(
                        Finding::new(
                            "A5-NDIS-EVENT",
                            Category::Network,
                            "INFO",
                            if identity.is_empty() {
                                Confidence::InsufficientData
                            } else {
                                Confidence::Confirmed
                            },
                            if recent {
                                Timing::Observed
                            } else {
                                Timing::Historical
                            },
                            identity,
                            &record.provider,
                        ),
                        "",
                        &code,
                    );
                }
                "SCHANNEL" if matches!(record.level, 1..=3) => {
                    let process = crate::events::schannel_process(&event);
                    let schannel_code = crate::events::schannel_code(&event);
                    if !schannel_code.is_empty() {
                        code = schannel_code;
                    }
                    attach(
                        Finding::new(
                            "A5-TLS-EVENT",
                            Category::Crypto,
                            "INFO",
                            Confidence::Confirmed,
                            if recent {
                                Timing::Observed
                            } else {
                                Timing::Historical
                            },
                            &process,
                            &record.provider,
                        ),
                        "",
                        &code,
                    );
                }
                _ => {}
            }
        }

        for name in groups {
            if name.trim().is_empty() {
                continue;
            }
            let service = services
                .get(&name.to_ascii_lowercase())
                .copied()
                .or_else(|| by_display.get(&name.to_lowercase()).copied().flatten());
            let key = service.map_or_else(|| name.to_lowercase(), |s| s.name.to_ascii_lowercase());
            if record.tag.starts_with("SCM")
                && inactive
                    .iter()
                    .any(|e| e.module.eq_ignore_ascii_case(&key) && e.event_id == Some(record.id))
            {
                continue;
            }
            let mut refs_missing = false;
            if let Some(indices) = missing.get(&key) {
                for &index in indices {
                    findings[index].add_event(i, record, code.clone());
                }
                refs_missing = true;
            }
            if refs_missing {
                continue;
            }
            let category = service.map_or(Category::Residual, |s| {
                component_category(s, refs.get(&key).map_or(&[], Vec::as_slice))
            });
            let active_failure = recent
                && record.level != 4
                && service.is_some_and(|s| {
                    let boot_driver = s.kind == "driver"
                        && matches!(
                            s.start_mode.to_ascii_lowercase().as_str(),
                            "boot" | "system"
                        );
                    let error = code
                        .trim_start_matches("%%")
                        .parse::<u32>()
                        .ok()
                        .or_else(|| {
                            code.strip_prefix("0x")
                                .and_then(|v| u32::from_str_radix(v, 16).ok())
                        });
                    let same_failure = error.filter(|e| !matches!(e, 0 | 1077)).is_some_and(|e| {
                        s.win32_exit_code == Some(e) || s.service_exit_code == Some(e)
                    });
                    !s.running()
                        && !s.disabled()
                        && !s.on_demand()
                        && s.path_state == FileState::Present
                        && (boot_driver || same_failure)
                });
            let timing = if active_failure {
                Timing::Current
            } else if !recent || service.is_some_and(|s| s.running() || s.disabled()) {
                Timing::Historical
            } else {
                Timing::Observed
            };
            let rule_id = if service.is_some_and(|s| s.path_state == FileState::Invalid) {
                "A5-SERVICE-PATH"
            } else {
                "A5-SCM-FAILURE"
            };
            let group = (
                rule_id,
                record.id,
                key,
                String::new(),
                String::new(),
                code.to_lowercase(),
            );
            if let Some(&index) = grouped.get(&group) {
                let f: &mut Finding = &mut findings[index];
                f.add_event(i, record, code.clone());
                if active_failure {
                    f.timing = Timing::Current;
                    f.severity = "WARNING";
                }
                continue;
            }
            let mut f = Finding::new(
                rule_id,
                category,
                if active_failure { "WARNING" } else { "INFO" },
                if active_failure || service.is_none() {
                    Confidence::Possible
                } else {
                    Confidence::Confirmed
                },
                timing,
                service.map_or(&name, |s| &s.name),
                &record.provider,
            );
            if let Some(s) = service {
                f.with_service(s);
            }
            f.add_event(i, record, code.clone());
            grouped.insert(group, findings.len());
            findings.push(f);
        }
    }
    Analysis {
        devices,
        findings,
        observations: obs.clone(),
    }
}
