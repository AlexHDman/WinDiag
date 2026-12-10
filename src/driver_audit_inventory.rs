//! Additional read-only observations from the A5 collector. The old DEV and
//! EVT records remain readable, including reports created before 1.36.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{RawEvent, file_name};

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct DeviceProperties {
    pub class_guid: String,
    pub hardware_ids: Vec<String>,
    pub compatible_ids: Vec<String>,
    pub present: Option<bool>,
    pub pnp_status: String,
    pub enumerator: String,
    pub device_kind: String,
    pub vendor_id: String,
    #[serde(rename = "dev_pid")]
    pub device_id: String,
    pub subsystem_id: String,
    pub revision: String,
    pub original_inf: String,
    pub image_path: String,
    pub image_signature: String,
    pub signer: String,
    pub sources: Vec<String>,
}

impl DeviceProperties {
    pub fn identify(&mut self) {
        let Some((bus, ids)) = self.hardware_ids.iter().find_map(|id| id.split_once('\\')) else {
            return;
        };
        let field = |keys: &[&str], length| {
            ids.split('&')
                .find_map(|part| {
                    let upper = part.to_ascii_uppercase();
                    keys.iter().find_map(|key| {
                        let code = upper.strip_prefix(key)?;
                        (code.len() == length && code.bytes().all(|b| b.is_ascii_hexdigit()))
                            .then(|| code.to_owned())
                    })
                })
                .unwrap_or_default()
        };
        if bus.eq_ignore_ascii_case("PCI") {
            self.vendor_id = field(&["VEN_"], 4);
            self.device_id = field(&["DEV_"], 4);
            self.subsystem_id = field(&["SUBSYS_"], 8);
            self.revision = field(&["REV_"], 2);
        } else if bus.eq_ignore_ascii_case("USB") {
            self.vendor_id = field(&["VID_"], 4);
            self.device_id = field(&["PID_"], 4);
            self.revision = field(&["REV_"], 4);
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FileState {
    #[default]
    Unknown,
    Present,
    Missing,
    Denied,
    Invalid,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct Service {
    pub name: String,
    pub display_name: String,
    pub kind: String,
    pub state: String,
    pub start_mode: String,
    pub path: String,
    pub path_state: FileState,
    pub service_dll: String,
    pub dll_state: FileState,
    pub win32_exit_code: Option<u32>,
    pub service_exit_code: Option<u32>,
    pub source: String,
    pub publisher: String,
    pub version: String,
}

impl Service {
    pub fn running(&self) -> bool {
        self.state.eq_ignore_ascii_case("Running")
    }

    pub fn disabled(&self) -> bool {
        self.start_mode.eq_ignore_ascii_case("Disabled")
    }

    pub fn on_demand(&self) -> bool {
        matches!(
            self.start_mode.to_ascii_lowercase().as_str(),
            "manual" | "demand"
        )
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct Reference {
    pub kind: String,
    pub target: String,
    pub component_id: String,
    pub service: String,
    pub enabled: Option<bool>,
    pub source: String,
    pub inf: String,
    pub service_registered: Option<bool>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct Protection {
    pub name: String,
    pub source: String,
    pub state: String,
    pub mode: String,
    pub realtime: Option<bool>,
    pub registration_state: Option<u32>,
    pub component_path: String,
    pub component_state: FileState,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct CryptoProvider {
    pub name: String,
    pub kind: String,
    pub path: String,
    pub path_state: FileState,
    pub source: String,
    pub publisher: String,
    pub version: String,
}

/// Stable identity plus all structured values from a selected log record.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct EventRecord {
    pub log: String,
    pub provider: String,
    pub id: u32,
    pub record_id: Option<u64>,
    pub time: String,
    pub level: u8,
    pub message: String,
    pub data: Vec<(String, String)>,
    pub props: Vec<String>,
    pub correlation: String,
    pub tag: String,
}

impl EventRecord {
    pub fn event(&self) -> crate::events::RawEvent {
        crate::events::RawEvent {
            log: self.log.clone(),
            provider: self.provider.clone(),
            id: self.id,
            time: self.time.clone(),
            level: self.level,
            message: self.message.clone(),
            data: self.data.clone(),
            correlation: self.correlation.clone(),
        }
    }

    pub fn legacy(&self) -> RawEvent {
        RawEvent {
            tag: self.tag.clone(),
            id: self.id,
            time: self.time.clone(),
            provider: self.provider.clone(),
            level: (self.level != 0).then_some(self.level as u32),
            props: self.props.clone(),
            message: self.message.clone(),
        }
    }

    pub fn code(&self) -> String {
        let scm = self.tag.starts_with("SCM");
        let scm_error_param = match self.id {
            7000 | 7023 | 7024 => Some("param2"),
            7001 => Some("param3"),
            _ => None,
        };
        self.data
            .iter()
            .filter(|(name, _)| {
                let name = name.to_ascii_lowercase();
                name.contains("error")
                    || name.contains("status")
                    || (scm && scm_error_param == Some(name.as_str()))
            })
            .map(|(_, value)| value.as_str())
            // SCM properties also contain durations, counters and action
            // parameters. Only message resource codes can be recognized
            // without knowing the EventData field name.
            .chain(
                self.props
                    .iter()
                    .map(String::as_str)
                    .filter(|v| !scm || v.starts_with("%%")),
            )
            .flat_map(|value| value.split(|c: char| c.is_whitespace() || ",;()".contains(c)))
            .find(|value| {
                value.starts_with("%%")
                    || value.starts_with("SEC_E_")
                    || value
                        .strip_prefix("0x")
                        .is_some_and(|h| h.len() == 8 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            })
            .unwrap_or_default()
            .into()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Observations {
    pub coverage: BTreeMap<String, String>,
    pub services: Vec<Service>,
    pub protection: Vec<Protection>,
    pub crypto: Vec<CryptoProvider>,
    pub references: Vec<Reference>,
    pub events: Vec<EventRecord>,
    pub manufacturer: String,
    pub system_model: String,
    pub board_vendor: String,
    pub board_model: String,
    pub portable: Option<bool>,
    pub interrupted: bool,
}

pub fn is_defender(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("microsoft defender") || name.contains("windows defender")
}

pub fn vendor_of_component(publisher: &str, product: &str) -> String {
    if !publisher.is_empty() {
        return publisher.to_owned();
    }
    // Name of the registered product/provider itself, never a device name.
    for (needle, vendor) in [
        ("microsoft", "Microsoft"),
        ("kaspersky", "Kaspersky"),
        ("dr.web", "Dr.Web"),
        ("eset", "ESET"),
        ("avast", "Avast"),
        ("avg ", "AVG"),
        ("bitdefender", "Bitdefender"),
        ("norton", "Norton"),
        ("cryptopro", "CryptoPro"),
        ("криптопро", "CryptoPro"),
        ("vipnet", "InfoTeCS"),
        ("рутокен", "Aktiv"),
        ("rutoken", "Aktiv"),
        ("jacarta", "Aladdin"),
    ] {
        if product.to_lowercase().contains(needle) {
            return vendor.to_owned();
        }
    }
    String::new()
}

pub fn recognized_crypto_component(path: &str) -> bool {
    matches!(
        file_name(path).to_ascii_lowercase().as_str(),
        "itccng.dll" | "itcspe.sys" | "itcspe.dll"
    )
}

#[cfg(windows)]
pub fn collect_native(dst: &mut Observations, errors: &mut Vec<String>) {
    use windows::Win32::System::{
        Com::{
            CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
            CoUninitialize,
        },
        SecurityCenter::{
            IWSCProductList, WSC_SECURITY_PRODUCT_STATE_EXPIRED, WSC_SECURITY_PRODUCT_STATE_OFF,
            WSC_SECURITY_PRODUCT_STATE_ON, WSC_SECURITY_PRODUCT_STATE_SNOOZED,
            WSC_SECURITY_PROVIDER_ANTIVIRUS, WSCProductList,
        },
    };
    use windows_sys::Win32::Security::Cryptography::{
        NCryptEnumStorageProviders, NCryptFreeBuffer, NCryptProviderName,
    };

    let antivirus = (|| -> windows::core::Result<()> {
        // The caller owns this worker thread. Each successful initialization,
        // including S_FALSE, is balanced after the product interfaces drop.
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok()? };
        struct Apartment;
        impl Drop for Apartment {
            fn drop(&mut self) {
                unsafe { CoUninitialize() };
            }
        }
        let _apartment = Apartment;
        // All COM objects and strings stay on this worker thread.
        let products: IWSCProductList =
            unsafe { CoCreateInstance(&WSCProductList, None, CLSCTX_INPROC_SERVER) }?;
        unsafe { products.Initialize(WSC_SECURITY_PROVIDER_ANTIVIRUS) }?;
        for i in 0..unsafe { products.Count() }? as u32 {
            let product = unsafe { products.get_Item(i) }?;
            let name = unsafe { product.ProductName() }?.to_string();
            let state = match unsafe { product.ProductState() }? {
                WSC_SECURITY_PRODUCT_STATE_ON => "ON",
                WSC_SECURITY_PRODUCT_STATE_OFF => "OFF",
                WSC_SECURITY_PRODUCT_STATE_SNOOZED => "SNOOZED",
                WSC_SECURITY_PRODUCT_STATE_EXPIRED => "EXPIRED",
                _ => "UNKNOWN",
            };
            dst.protection.push(Protection {
                name,
                state: state.into(),
                source: "Windows Security Center / IWscProduct".into(),
                ..Default::default()
            });
        }
        Ok(())
    })();
    let status = match antivirus {
        Ok(()) => "COMPLETE",
        Err(err) => {
            errors.push(format!("A5 Windows Security Center: {}", err.code()));
            "UNAVAILABLE"
        }
    };
    dst.coverage
        .insert("Windows Security Center".into(), status.into());

    let mut count = 0;
    let mut list: *mut NCryptProviderName = std::ptr::null_mut();
    // The API returns provider names and comments only. No provider is
    // opened and no key handles or containers are enumerated.
    let status = unsafe { NCryptEnumStorageProviders(&mut count, &mut list, 0) };
    if status == 0 {
        if !list.is_null() {
            // Windows owns these strings until NCryptFreeBuffer.
            for entry in unsafe { std::slice::from_raw_parts(list, count as usize) } {
                if !entry.pszName.is_null()
                    && let Ok(name) = unsafe { windows::core::PCWSTR(entry.pszName).to_string() }
                {
                    dst.crypto.push(CryptoProvider {
                        name,
                        kind: "KSP".into(),
                        source: "NCryptEnumStorageProviders".into(),
                        ..Default::default()
                    });
                }
            }
        }
        dst.coverage.insert("CNG KSP".into(), "COMPLETE".into());
    } else {
        dst.coverage.insert("CNG KSP".into(), "UNAVAILABLE".into());
        errors.push(format!("A5 CNG KSP: 0x{:08X}", status as u32));
    }
    if !list.is_null() {
        unsafe { NCryptFreeBuffer(list.cast()) };
    }
}
