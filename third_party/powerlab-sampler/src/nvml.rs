//! NVIDIA GPU telemetry through the vendor's own `nvml.dll`.
//!
//! NVML is loaded dynamically and its absence is a normal condition, not a failure:
//! a machine without an NVIDIA GPU, or with a driver too old to export these entry
//! points, simply has no NVML provider. `nvml.dll` is present on every machine with
//! an NVIDIA driver, so the module is only ever loaded when the vendor put it there
//! — this project installs nothing.

use std::ffi::c_void;

use powerlab_core::ipc::{Confidence, Group, Metric, MetricState};

use crate::ffi;

/// The NVML entry points, resolved at runtime.
///
/// Resolving them through `GetProcAddress` keeps `nvml.dll` an ordinary optional
/// dependency: a machine without an NVIDIA driver has no such DLL and no import
/// library, which is a normal condition and not a build or startup failure.
pub struct NvmlApi {
    /// Kept so the library is unloaded only after every session is done with it.
    module: *mut c_void,
    init: unsafe extern "system" fn() -> ffi::NVML_STATUS,
    shutdown: unsafe extern "system" fn() -> ffi::NVML_STATUS,
    device_count: unsafe extern "system" fn(*mut u32) -> ffi::NVML_STATUS,
    handle_by_index: unsafe extern "system" fn(u32, *mut *mut c_void) -> ffi::NVML_STATUS,
    device_name: unsafe extern "system" fn(*mut c_void, *mut u8, u32) -> ffi::NVML_STATUS,
    temperature: unsafe extern "system" fn(*mut c_void, i32, *mut u32) -> ffi::NVML_STATUS,
    power_usage: unsafe extern "system" fn(*mut c_void, *mut u32) -> ffi::NVML_STATUS,
    utilization:
        unsafe extern "system" fn(*mut c_void, *mut ffi::NvmlUtilization) -> ffi::NVML_STATUS,
    clock_info: unsafe extern "system" fn(*mut c_void, i32, *mut u32) -> ffi::NVML_STATUS,
    memory_info: unsafe extern "system" fn(*mut c_void, *mut ffi::NvmlMemory) -> ffi::NVML_STATUS,
    fan_speed: unsafe extern "system" fn(*mut c_void, *mut u32) -> ffi::NVML_STATUS,
    power_limit: unsafe extern "system" fn(*mut c_void, *mut u32) -> ffi::NVML_STATUS,
}

// SAFETY: the function pointers are plain code addresses and the module handle is an
// opaque token. Both are valid for the process lifetime and are only invoked from the
// sampler's single worker thread.

impl Drop for NvmlApi {
    fn drop(&mut self) {
        if !self.module.is_null() {
            unsafe {
                ffi::FreeLibrary(self.module);
            }
            self.module = std::ptr::null_mut();
        }
    }
}

struct LibraryGuard(*mut c_void);
impl Drop for LibraryGuard {
    fn drop(&mut self) {
        unsafe {
            ffi::FreeLibrary(self.0);
        }
    }
}
impl NvmlApi {
    /// Load `nvml.dll` and resolve every entry point this module uses.
    pub fn load() -> Result<NvmlApi, String> {
        let wide = ffi::to_wide("nvml.dll");
        let module =
            unsafe { ffi::LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), 0x0000_0800) };
        if module.is_null() {
            return Err(
                "nvml.dll не найдена: драйвер NVIDIA не установлен, это не отказ PowerLab"
                    .to_string(),
            );
        }

        let guard = LibraryGuard(module);
        // Every symbol is required. A partially resolved table would fail later, at
        // a point where the reason is no longer obvious, so resolution is all-or-
        // nothing and reports the first missing name.
        unsafe fn resolve<T>(module: *mut c_void, name: &str) -> Result<T, String> {
            let c_name = std::ffi::CString::new(name)
                .map_err(|_| format!("некорректное имя символа NVML: {name}"))?;
            let address = ffi::GetProcAddress(module, c_name.as_ptr() as *const u8);
            if address.is_null() {
                return Err(format!(
                    "nvml.dll не экспортирует {name}: версия драйвера несовместима"
                ));
            }
            Ok(std::mem::transmute_copy::<*mut c_void, T>(&address))
        }

        let api = NvmlApi {
            module,
            init: unsafe { resolve(module, "nvmlInit_v2")? },
            shutdown: unsafe { resolve(module, "nvmlShutdown")? },
            device_count: unsafe { resolve(module, "nvmlDeviceGetCount_v2")? },
            handle_by_index: unsafe { resolve(module, "nvmlDeviceGetHandleByIndex_v2")? },
            device_name: unsafe { resolve(module, "nvmlDeviceGetName")? },
            temperature: unsafe { resolve(module, "nvmlDeviceGetTemperature")? },
            power_usage: unsafe { resolve(module, "nvmlDeviceGetPowerUsage")? },
            utilization: unsafe { resolve(module, "nvmlDeviceGetUtilizationRates")? },
            clock_info: unsafe { resolve(module, "nvmlDeviceGetClockInfo")? },
            memory_info: unsafe { resolve(module, "nvmlDeviceGetMemoryInfo")? },
            fan_speed: unsafe { resolve(module, "nvmlDeviceGetFanSpeed")? },
            power_limit: unsafe { resolve(module, "nvmlDeviceGetPowerManagementLimit")? },
        };
        std::mem::forget(guard);
        Ok(api)
    }
}

/// One NVML session: the library is initialised once and shut down on drop.
pub struct NvmlSession {
    api: NvmlApi,
    devices: Vec<Device>,
    enumeration_errors: Vec<Metric>,
}

struct Device {
    index: u32,
    name: String,
    handle: *mut c_void,
}

impl Drop for NvmlSession {
    fn drop(&mut self) {
        // Shutdown pairs with a successful init. A failure here is not actionable,
        // so it is not propagated out of a destructor.
        unsafe {
            (self.api.shutdown)();
        }
        // `api` is dropped after this, which unloads the library only once every
        // session has finished with it.
    }
}

/// The NVML provider's identity, used in every metric's `source`.
const SOURCE: &str = "vendor.nvidia/nvml";

impl NvmlSession {
    /// Load NVML and enumerate the GPUs.
    pub fn open() -> Result<NvmlSession, String> {
        let api = NvmlApi::load()?;
        let status = unsafe { (api.init)() };
        if status != ffi::NVML_SUCCESS {
            return Err(format!(
                "nvmlInit не выполнена (NVML {status}): {}",
                nvml_error_name(status)
            ));
        }
        let mut count: u32 = 0;
        let status = unsafe { (api.device_count)(&mut count) };
        if status != ffi::NVML_SUCCESS {
            unsafe {
                (api.shutdown)();
            }
            return Err(format!(
                "nvmlDeviceGetCount не выполнена (NVML {status}): {}",
                nvml_error_name(status)
            ));
        }
        if count > 256 {
            unsafe {
                (api.shutdown)();
            }
            return Err("NVML device count exceeds safety limit".into());
        }
        let mut devices = Vec::new();
        let mut enumeration_errors = Vec::new();
        for index in 0..count {
            let mut handle: *mut c_void = std::ptr::null_mut();
            let status = unsafe { (api.handle_by_index)(index, &mut handle) };
            if status != ffi::NVML_SUCCESS || handle.is_null() {
                // Keep the failed index visible while retaining healthy adapters.
                enumeration_errors.push(enumeration_error(index, status));
                continue;
            }
            let mut buffer = [0u8; 96];
            let name = match unsafe { (api.device_name)(handle, buffer.as_mut_ptr(), 96) } {
                ffi::NVML_SUCCESS => {
                    let end = buffer.iter().position(|b| *b == 0).unwrap_or(buffer.len());
                    String::from_utf8_lossy(&buffer[..end]).to_string()
                }
                _ => format!("NVIDIA GPU {index}"),
            };
            devices.push(Device {
                index,
                name,
                handle,
            });
        }
        if devices.is_empty() {
            unsafe {
                (api.shutdown)();
            }
            return Err(format!(
                "NVML returned no usable GPU; enumeration failures: {}",
                enumeration_errors
                    .iter()
                    .filter_map(|m| m.reason.as_deref())
                    .collect::<Vec<_>>()
                    .join("; ")
            ));
        }
        Ok(NvmlSession {
            api,
            devices,
            enumeration_errors,
        })
    }

    pub fn device_count(&self) -> usize {
        self.devices.len()
    }

    /// Read every supported metric for every GPU.
    pub fn metrics(&self) -> Vec<Metric> {
        let mut out = self.enumeration_errors.clone();
        for device in &self.devices {
            let prefix = format!("gpu.{}", device.index);

            // Presence, so a GPU that exists but exposes nothing is still visible.
            // The value is a unit-less 1 and the model name is the note: the contract
            // forbids a value-carrying state from having no value, and it is right to.
            let mut present = Metric::measured(
                &format!("{prefix}.present"),
                &format!("GPU {}: {}", device.index, device.name),
                Group::Gpu,
                "",
                1.0,
                SOURCE,
            );
            present.confidence = Confidence::High;
            present.notes.push(device.name.clone());
            out.push(present);

            out.push(self.temperature(device, &prefix));
            out.push(self.power(device, &prefix));
            out.push(self.power_limit(device, &prefix));
            out.push(self.utilization(device, &prefix));
            out.extend(self.memory(device, &prefix));
            out.push(self.clock(device, &prefix, "sm", "Частота GPU", ffi::NVML_CLOCK_SM));
            out.push(self.clock(
                device,
                &prefix,
                "mem",
                "Частота памяти GPU",
                ffi::NVML_CLOCK_MEM,
            ));
            out.push(self.fan(device, &prefix));

            // Metrics NVML does not expose here are UNSUPPORTED with a reason rather
            // than omitted, so the operator can see the channel was considered.
            out.push(Metric::unavailable(
                &format!("{prefix}.hotspot"),
                "Температура hotspot GPU",
                Group::Gpu,
                "°C",
                MetricState::Unsupported,
                "Этот адаптер PowerLab не запрашивает hotspot; поддержка конкретной GPU не проверена",
                SOURCE,
            ));
            out.push(Metric::unavailable(
                &format!("{prefix}.voltage"),
                "Напряжение ядра GPU",
                Group::Gpu,
                "V",
                MetricState::Unsupported,
                "Этот адаптер PowerLab не запрашивает напряжение GPU; значение не оценивается",
                SOURCE,
            ));
        }
        out
    }

    fn temperature(&self, device: &Device, prefix: &str) -> Metric {
        let mut value: u32 = 0;
        let status =
            unsafe { (self.api.temperature)(device.handle, ffi::NVML_TEMPERATURE_GPU, &mut value) };
        match status {
            ffi::NVML_SUCCESS => {
                let mut metric = Metric::measured(
                    &format!("{prefix}.temperature"),
                    "Температура GPU",
                    Group::Gpu,
                    "°C",
                    value as f64,
                    SOURCE,
                );
                metric.sensor = Some(format!("nvml:gpu{}/temperature", device.index));
                metric.confidence = Confidence::High;
                metric
            }
            other => nvml_metric(
                &format!("{prefix}.temperature"),
                "Температура GPU",
                Group::Gpu,
                "°C",
                other,
            ),
        }
    }

    fn power(&self, device: &Device, prefix: &str) -> Metric {
        let mut milliwatts: u32 = 0;
        let status = unsafe { (self.api.power_usage)(device.handle, &mut milliwatts) };
        match status {
            ffi::NVML_SUCCESS => {
                // NVML reports milliwatts here.
                let watts = milliwatts as f64 / 1000.0;
                let mut metric = Metric::measured(
                    &format!("{prefix}.power"),
                    "Мощность платы GPU и связанной памяти",
                    Group::Gpu,
                    "W",
                    watts,
                    SOURCE,
                );
                metric.sensor = Some(format!("nvml:gpu{}/power", device.index));
                metric.confidence = Confidence::High;
                metric.raw_value = Some(milliwatts as f64);
                metric.raw_unit = Some("mW".into());
                metric.notes.push(
                    "Board/module scope, not chip-only. NVIDIA driver may average over one second."
                        .into(),
                );
                metric.notes.push(format!("NVML сообщил {milliwatts} мВт"));
                metric
            }
            other => nvml_metric(
                &format!("{prefix}.power"),
                "Мощность платы GPU и связанной памяти",
                Group::Gpu,
                "W",
                other,
            ),
        }
    }

    fn power_limit(&self, device: &Device, prefix: &str) -> Metric {
        let mut milliwatts: u32 = 0;
        let status = unsafe { (self.api.power_limit)(device.handle, &mut milliwatts) };
        match status {
            ffi::NVML_SUCCESS => {
                let mut metric = Metric::measured(
                    &format!("{prefix}.power_limit"),
                    "Лимит мощности GPU",
                    Group::Gpu,
                    "W",
                    milliwatts as f64 / 1000.0,
                    SOURCE,
                );
                metric.kind = powerlab_core::ipc::ValueKind::Derived;
                metric.confidence = Confidence::High;
                metric
                    .notes
                    .push("заявленный драйвером лимит, а не потребление".to_string());
                metric
            }
            other => nvml_metric(
                &format!("{prefix}.power_limit"),
                "Лимит мощности GPU",
                Group::Gpu,
                "W",
                other,
            ),
        }
    }

    fn utilization(&self, device: &Device, prefix: &str) -> Metric {
        let mut rates = ffi::NvmlUtilization::default();
        let status = unsafe { (self.api.utilization)(device.handle, &mut rates) };
        match status {
            ffi::NVML_SUCCESS => {
                let mut metric = Metric::measured(
                    &format!("{prefix}.load"),
                    "Загрузка GPU",
                    Group::Gpu,
                    "%",
                    rates.gpu as f64,
                    SOURCE,
                );
                metric.confidence = Confidence::High;
                metric
            }
            other => nvml_metric(
                &format!("{prefix}.load"),
                "Загрузка GPU",
                Group::Gpu,
                "%",
                other,
            ),
        }
    }

    /// VRAM load (%) and VRAM used (MiB) from one `nvmlDeviceGetMemoryInfo` call.
    ///
    /// Both readings describe the same call, so they can never disagree; a failed or
    /// inconsistent call makes both unavailable rather than inventing either.
    fn memory(&self, device: &Device, prefix: &str) -> Vec<Metric> {
        let mut memory = ffi::NvmlMemory::default();
        let status = unsafe { (self.api.memory_info)(device.handle, &mut memory) };
        let (load_id, load_label) = (
            format!("{prefix}.memory_load"),
            "Занятость видеопамяти (VRAM)",
        );
        let (used_id, used_label) = (format!("{prefix}.memory_used"), "Занятая память GPU (VRAM)");
        match status {
            ffi::NVML_SUCCESS
                if memory.total > 0
                    && memory.used <= memory.total
                    && memory.free <= memory.total =>
            {
                let used_percent = memory.used as f64 / memory.total as f64 * 100.0;
                let mut metric =
                    Metric::measured(&load_id, load_label, Group::Gpu, "%", used_percent, SOURCE);
                metric.kind = powerlab_core::ipc::ValueKind::Derived;
                metric.raw_value = Some(memory.used as f64);
                metric.raw_unit = Some("bytes".into());
                metric.confidence = Confidence::High;
                metric.notes.push(format!(
                    "raw bytes: used={} total={} free={}",
                    memory.used, memory.total, memory.free
                ));
                metric.notes.push(format!(
                    "{} МиБ занято из {} МиБ",
                    memory.used / 1024 / 1024,
                    memory.total / 1024 / 1024
                ));
                let mut used = Metric::measured(
                    &used_id,
                    used_label,
                    Group::Gpu,
                    "MiB",
                    memory.used as f64 / (1024.0 * 1024.0),
                    SOURCE,
                );
                used.raw_value = Some(memory.used as f64);
                used.raw_unit = Some("bytes".into());
                used.confidence = Confidence::High;
                used.notes.push(format!(
                    "nvmlDeviceGetMemoryInfo: total={} МиБ",
                    memory.total / 1024 / 1024
                ));
                vec![metric, used]
            }
            other => vec![
                nvml_metric(&load_id, load_label, Group::Gpu, "%", other),
                nvml_metric(&used_id, used_label, Group::Gpu, "MiB", other),
            ],
        }
    }

    fn clock(&self, device: &Device, prefix: &str, key: &str, label: &str, kind: i32) -> Metric {
        let mut mhz: u32 = 0;
        let status = unsafe { (self.api.clock_info)(device.handle, kind, &mut mhz) };
        let id = format!("{prefix}.clock.{key}");
        match status {
            ffi::NVML_SUCCESS => {
                let mut metric =
                    Metric::measured(&id, label, Group::Gpu, "MHz", mhz as f64, SOURCE);
                metric.confidence = Confidence::High;
                metric
            }
            other => nvml_metric(&id, label, Group::Gpu, "MHz", other),
        }
    }

    fn fan(&self, device: &Device, prefix: &str) -> Metric {
        let mut percent: u32 = 0;
        let status = unsafe { (self.api.fan_speed)(device.handle, &mut percent) };
        let id = format!("{prefix}.fan");
        match status {
            ffi::NVML_SUCCESS => {
                // The id says percent, so the unit must too: a raw RPM would be a
                // different quantity and is not what NVML returns here.
                let mut metric = Metric::measured(
                    &id,
                    "Вентилятор GPU",
                    Group::Cooling,
                    "%",
                    percent as f64,
                    SOURCE,
                );
                metric.confidence = Confidence::High;
                metric.notes.push(
                    "NVML сообщает скорость вентилятора в процентах; обороты в минуту эта функция не возвращает"
                        .to_string(),
                );
                metric
            }
            other => {
                let mut metric = nvml_metric(&id, "Вентилятор GPU", Group::Cooling, "%", other);
                // A zero-RPM fan is a real reading on a passively cooled card with
                // fan-stop, so it is not treated as absent.
                if other == 999 {
                    metric.state = MetricState::Unsupported;
                    metric.reason = Some(
                        "видеокарта не сообщает скорость вентилятора (возможно, пассивное охлаждение)"
                            .to_string(),
                    );
                }
                metric
            }
        }
    }
}

/// Build a metric from a failed NVML call.
///
/// NVML failures are provider failures, never "no data": the GPU answered that the
/// call did not work, which is `ERROR` with the vendor's code.
fn enumeration_error(index: u32, code: ffi::NVML_STATUS) -> Metric {
    Metric::unavailable(&format!("gpu.{index}.enumeration"), "NVIDIA adapter enumeration", Group::Gpu, "",
        MetricState::Error, format!("nvmlDeviceGetHandleByIndex_v2({index}) failed or returned a null handle; NVML {code}: {}",nvml_error_name(code)), SOURCE)
}

fn nvml_metric(
    id: &str,
    label: &str,
    group: Group,
    unit: &str,
    status: ffi::NVML_STATUS,
) -> Metric {
    // `NVML_ERROR_NOT_SUPPORTED` is the one status that means "this device does not
    // implement it", which is genuinely UNSUPPORTED rather than a failure.
    let (state, prefix) = if status == NVML_ERROR_NOT_SUPPORTED {
        (MetricState::Unsupported, "видеокарта не поддерживает")
    } else {
        (MetricState::Error, "ошибка NVML")
    };
    Metric::unavailable(
        id,
        label,
        group,
        unit,
        state,
        format!("{prefix}: {} (NVML {status})", nvml_error_name(status)),
        SOURCE,
    )
}

/// `NVML_ERROR_NOT_SUPPORTED`.
const NVML_ERROR_NOT_SUPPORTED: ffi::NVML_STATUS = 3;

/// Names for the NVML status codes this module can meet.
fn nvml_error_name(status: ffi::NVML_STATUS) -> &'static str {
    match status {
        0 => "успех",
        1 => "неинициализированная библиотека",
        2 => "неверный аргумент",
        3 => "не поддерживается устройством",
        4 => "недостаточно памяти",
        5 => "драйвер не загружен",
        6 => "недостаточно прав",
        7 => "слишком много видеокарт",
        8 => "неверный дескриптор",
        9 => "неизвестная ошибка",
        10 => "не найдено",
        11 => "тайм-аут",
        12 => "версия не совпадает",
        13 => "библиотека не найдена",
        14 => "функция не найдена",
        15 => "сбой инициализации",
        16 => "драйвер выгружается",
        _ => "нераспознанный код NVML",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_status_name_is_recognised_for_the_common_codes() {
        for status in 0..=16 {
            assert_ne!(
                nvml_error_name(status),
                "нераспознанный код NVML",
                "status {status}"
            );
        }
    }

    #[test]
    fn an_unsupported_device_is_not_an_error() {
        let metric = nvml_metric("gpu.0.x", "X", Group::Gpu, "W", NVML_ERROR_NOT_SUPPORTED);
        assert_eq!(metric.state, MetricState::Unsupported);
        assert!(metric.value.is_none());
        assert!(metric.reason.unwrap().contains("не поддерживает"));
    }

    #[test]
    fn a_real_nvml_failure_is_an_error_and_keeps_its_code() {
        for status in [1, 5, 6, 9, 999] {
            let metric = nvml_metric("gpu.0.x", "X", Group::Gpu, "W", status);
            assert_eq!(metric.state, MetricState::Error, "status {status}");
            let reason = metric.reason.unwrap();
            assert!(
                reason.contains(&format!("NVML {status}")),
                "the vendor code must survive: {reason}"
            );
        }
    }
}

#[cfg(test)]
mod closure_tests {
    use super::*;
    #[test]
    fn enumeration_failure_keeps_index_and_error() {
        let m = enumeration_error(2, 15);
        assert_eq!(m.id, "gpu.2.enumeration");
        assert_eq!(m.state, MetricState::Error);
        assert!(m.value.is_none());
        assert!(m.reason.unwrap().contains("NVML 15"));
    }
}
