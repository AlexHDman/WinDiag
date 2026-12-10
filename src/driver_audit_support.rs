//! User-initiated driver research. Only a model-level Hardware ID can
//! become part of a network URL. A PnP instance ID is used only by the local
//! Windows matching query, as a single process argument.
use std::collections::BTreeMap;

use super::{RawDevice, inventory::Observations};

type Support = (&'static str, &'static str);

fn board_support(maker: &str) -> Option<Support> {
    Some(match crate::bios::norm(maker).trim_end_matches('.') {
        "ASUS" | "ASUSTEK COMPUTER INC" => {
            ("ASUS", "https://www.asus.com/support/download-center/")
        }
        "MSI" | "MICRO-STAR INTERNATIONAL CO., LTD" => {
            ("MSI", "https://www.msi.com/support/download")
        }
        "GIGABYTE" | "GIGABYTE TECHNOLOGY CO., LTD" => {
            ("Gigabyte", "https://www.gigabyte.com/Support")
        }
        "ASROCK" | "ASROCK INC" => ("ASRock", "https://www.asrock.com/support/"),
        _ => return None,
    })
}

fn system_support(maker: &str) -> Option<Support> {
    Some(match crate::bios::norm(maker).trim_end_matches('.') {
        "LENOVO" | "LENOVO GROUP LIMITED" => ("Lenovo", "https://pcsupport.lenovo.com/"),
        "HP" | "HP INC" | "HEWLETT-PACKARD" => ("HP", "https://support.hp.com/us-en/drivers"),
        "DELL" | "DELL INC" | "DELL COMPUTER CORPORATION" => {
            ("Dell", "https://www.dell.com/support/home/")
        }
        "ACER" | "ACER INCORPORATED" => (
            "Acer",
            "https://www.acer.com/us-en/support/drivers-and-manuals",
        ),
        maker => return board_support(maker),
    })
}

fn semiconductor_support(maker: &str, vendor_id: &str) -> Option<Support> {
    let brand = crate::bios::norm(maker);
    let names = [
        (
            "INTEL",
            "Intel",
            "https://www.intel.com/content/www/us/en/download-center/home.html",
            &["8086"][..],
        ),
        (
            "AMD",
            "AMD",
            "https://www.amd.com/en/support/download/drivers.html",
            &["1002", "1022"][..],
        ),
        (
            "NVIDIA",
            "NVIDIA",
            "https://www.nvidia.com/en-us/drivers/",
            &["10DE"][..],
        ),
        (
            "REALTEK",
            "Realtek",
            "https://www.realtek.com/Download/List",
            &["10EC", "0BDA"][..],
        ),
        (
            "MEDIATEK",
            "MediaTek",
            "https://www.mediatek.com/support",
            &["14C3", "0E8D"][..],
        ),
        (
            "QUALCOMM",
            "Qualcomm",
            "https://www.qualcomm.com/support",
            &["168C", "17CB"][..],
        ),
        (
            "BROADCOM",
            "Broadcom",
            "https://support.broadcom.com/",
            &["14E4"][..],
        ),
    ];
    names.into_iter().find_map(|(prefix, label, url, ids)| {
        (brand == prefix
            || brand
                .strip_prefix(prefix)
                .is_some_and(|tail| tail.starts_with(' '))
            || (prefix == "AMD" && brand.starts_with("ADVANCED MICRO DEVICES"))
            || ids.contains(&vendor_id))
        .then_some((label, url))
    })
}

pub fn support(device: &RawDevice, system: &Observations) -> Option<Support> {
    let maker = system_support(&system.manufacturer);
    let system_named = !matches!(
        crate::bios::norm(&system.system_model).as_str(),
        "" | "SYSTEM PRODUCT NAME" | "DEFAULT STRING" | "TO BE FILLED BY O.E.M."
    );
    if (system.portable != Some(false) || system_named)
        && let Some(maker) = maker
    {
        return Some(maker);
    }
    // When a machine is a notebook or an identified OEM system, never
    // substitute the board's retail page for system support.
    if system.portable == Some(false)
        && (!system_named
            || crate::bios::norm(&system.system_model) == crate::bios::norm(&system.board_model))
        && let Some(board) = board_support(&system.board_vendor)
    {
        return Some(board);
    }
    semiconductor_support(&device.manufacturer, &device.properties.vendor_id)
        .or_else(|| semiconductor_support(&device.provider, &device.properties.vendor_id))
}

fn catalog_query(device: &RawDevice) -> Option<String> {
    use std::sync::LazyLock;
    static SAFE_MODEL: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
        r"(?i)^(?:PCI\\VEN_[0-9a-f]{4}&DEV_[0-9a-f]{4}(?:&SUBSYS_[0-9a-f]{8})?(?:&REV_[0-9a-f]{2})?|USB\\VID_[0-9a-f]{4}&PID_[0-9a-f]{4}(?:&REV_[0-9a-f]{4})?(?:&MI_[0-9a-f]{2})?|ACPI\\(?:PNP[0-9a-f]{4}|ACPI[0-9a-f]{4}))$"
    ).expect("fixed Hardware ID pattern")
    });
    device
        .properties
        .hardware_ids
        .iter()
        .map(|s| s.trim())
        .find(|id| SAFE_MODEL.is_match(id))
        .map(|id| {
            id.to_ascii_uppercase()
                .replace('\\', "%5C")
                .replace('&', "%26")
        })
}

pub fn catalog_link(device: &RawDevice) -> String {
    match catalog_query(device) {
        Some(id) => format!("https://www.catalog.update.microsoft.com/Search.aspx?q={id}"),
        None => "https://www.catalog.update.microsoft.com/".to_owned(),
    }
}

#[derive(Clone, Debug, Default)]
pub struct MatchingDrivers {
    pub output: String,
    pub alternative_count: usize,
}

fn matching_result(output: String, installed: &str) -> MatchingDrivers {
    // Keep Microsoft's complete result for every language. Only claim an
    // alternative when a distinct package occurs as a ranked driver.
    let mut ranked = BTreeMap::new();
    let mut package = None;
    for (key, val) in output.lines().filter_map(|line| line.split_once(':')) {
        let key = key.trim().to_lowercase();
        let value = val.trim();
        if matches!(key.as_str(), "driver name" | "имя драйвера")
            && value.to_ascii_lowercase().ends_with(".inf")
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        {
            package = Some(value.to_ascii_lowercase());
        } else if matches!(
            key.as_str(),
            "driver rank" | "rank" | "ранг драйвера" | "ранг"
        ) && let Some(name) = package.take()
            && let Some(rank) = value
                .get(..2)
                .filter(|s| s.eq_ignore_ascii_case("0x"))
                .and_then(|_| u32::from_str_radix(&value[2..], 16).ok())
        {
            ranked.insert(name, rank);
        }
    }
    let alternative_count = ranked
        .keys()
        .filter(|inf| !inf.eq_ignore_ascii_case(installed))
        .count();
    MatchingDrivers {
        output,
        alternative_count,
    }
}

#[cfg(windows)]
pub fn matching_drivers(instance: &str, installed: &str) -> Result<MatchingDrivers, String> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    if instance.trim().is_empty() || instance.contains(['\0', '\n', '\r', '"']) {
        return Err("Invalid local PnP instance ID".into());
    }
    let dir = crate::repair::NativeRunner::system_dir().map_err(|err| format!("{err:?}"))?;
    let mut cmd = Command::new(dir.join("pnputil.exe"));
    cmd.args(["/enum-devices", "/instanceid", instance, "/drivers"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut worker = crate::engine::ProcessGuard::spawn(cmd).map_err(|e| e.to_string())?;
    let stdout = worker
        .child_mut()
        .stdout
        .take()
        .ok_or("Missing PnPUtil stdout")?;
    let stderr = worker
        .child_mut()
        .stderr
        .take()
        .ok_or("Missing PnPUtil stderr")?;
    let read = |mut pipe: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            pipe.read_to_end(&mut bytes)?;
            Ok::<_, std::io::Error>(crate::repair::decode(&bytes))
        })
    };
    let out = read(Box::new(stdout));
    let err = read(Box::new(stderr));
    let exit = worker.wait_or_cancel(&AtomicBool::new(false), Some(Duration::from_secs(25)));
    drop(worker);
    let out = out
        .join()
        .map_err(|_| "PnPUtil stdout worker failed")?
        .map_err(|e| e.to_string())?;
    let err = err
        .join()
        .map_err(|_| "PnPUtil stderr worker failed")?
        .map_err(|e| e.to_string())?;
    match exit {
        Ok(status)
            if status.success()
                && out
                    .to_ascii_uppercase()
                    .contains(&instance.to_ascii_uppercase()) =>
        {
            Ok(matching_result(out, installed))
        }
        Ok(status) => Err(format!(
            "PnPUtil {status}\n{}",
            if err.trim().is_empty() { out } else { err }
        )),
        Err(_) => Err("PnPUtil: timed out or could not complete".into()),
    }
}

#[cfg(not(windows))]
pub fn matching_drivers(_: &str, _: &str) -> Result<MatchingDrivers, String> {
    Err("PnPUtil is available only on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbound_query_accepts_model_only() {
        let mut dev = RawDevice {
            pnp_id: r"USB\VID_1234&PID_1234\CUSTOMER12345".into(),
            ..Default::default()
        };
        assert!(!catalog_link(&dev).contains("?q="));
        dev.properties.hardware_ids =
            vec![dev.pnp_id.clone(), r"USB\VID_1234&PID_1234&REV_0001".into()];
        let link = catalog_link(&dev);
        assert!(link.ends_with("USB%5CVID_1234%26PID_1234%26REV_0001"));
        assert!(!link.contains("CUSTOMER"));
    }

    #[test]
    fn oem_support_takes_priority_and_arbitrary_data_cannot_become_a_url() {
        let mut dev = RawDevice {
            manufacturer: "Intel".into(),
            ..Default::default()
        };
        let mut obs = Observations {
            manufacturer: "Dell Inc.".into(),
            system_model: "Latitude Test".into(),
            board_vendor: "MSI".into(),
            portable: Some(true),
            ..Default::default()
        };
        assert_eq!(support(&dev, &obs).unwrap().0, "Dell");
        obs.manufacturer = "Unknown".into();
        assert_eq!(support(&dev, &obs).unwrap().0, "Intel");
        dev.manufacturer = "https://untrusted.example".into();
        assert!(support(&dev, &obs).is_none());
    }

    #[test]
    fn counts_only_named_and_ranked_alternatives() {
        let raw = "Driver Name: oem0.inf\nDriver Name: oem1.inf\nDriver Rank: 0x00FF0001\nИмя драйвера: oem2.inf\nРанг: 0x00FF0002\n";
        let got = matching_result(raw.into(), "oem1.inf");
        assert_eq!(got.alternative_count, 1);
        assert_eq!(got.output, raw);
    }
}
