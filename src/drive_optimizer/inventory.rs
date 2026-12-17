use super::*;
use crate::storage_topology::VolumeInfo;

pub(super) fn one_or_many<'de, D, T>(reader: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Items<T> {
        Many(Vec<T>),
        One(T),
    }
    Ok(match Option::<Items<T>>::deserialize(reader)? {
        Some(Items::Many(items)) => items,
        Some(Items::One(item)) => vec![item],
        None => Vec::new(),
    })
}

pub(super) fn parse(out: &str) -> Result<Snapshot, String> {
    let json = ps_exec::marked_line(out, "WD_OPT_INVENTORY ").ok_or("INVENTORY_RECORD_MISSING")?;
    serde_json::from_str(json).map_err(|e| {
        format!(
            "INVENTORY_FORMAT_INVALID ({:?} at {}:{})",
            e.classify(),
            e.line(),
            e.column()
        )
    })
}

fn powershell(budget: Duration) -> Result<Snapshot, String> {
    let cmd = command(serde_json::json!({"mode": "inventory"}))?;
    let (out, exit) =
        ps_exec::run_capture_observed_controlled(cmd, budget, &AtomicBool::new(false), |_| {})
            .map_err(|e| format!("STORAGE_SOURCE_UNAVAILABLE: {e}"))?;
    match exit {
        ps_exec::CaptureExit::Exited(status) if status.success() => parse(&out),
        ps_exec::CaptureExit::Exited(status) => {
            let provider: Option<serde_json::Value> = record(&out, "WD_OPT_ERROR ");
            let code = provider
                .as_ref()
                .and_then(|v| v.get("code"))
                .and_then(|v| v.as_i64());
            Err(format!(
                "STORAGE_PROVIDER_EXIT: {status} / {}",
                code.map_or_else(|| "—".into(), |v| v.to_string())
            ))
        }
        ps_exec::CaptureExit::TimedOut => Err("INVENTORY_TIMEOUT".into()),
        ps_exec::CaptureExit::Cancelled => Err("INVENTORY_CANCELLED".into()),
    }
}

pub(super) fn read() -> Result<Snapshot, String> {
    let first = powershell(READ_LIMIT * 2 / 3);
    let reason = match &first {
        Err(e) if !e.contains("CANCELLED") => Some(e.clone()),
        Ok(s) if s.disks.is_empty() => Some("EMPTY_STORAGE_RESPONSE".to_string()),
        _ => None,
    };
    let powershell = if let Some(reason) = reason {
        std::thread::sleep(Duration::from_millis(180));
        match powershell(READ_LIMIT / 3) {
            Ok(mut s) if !s.disks.is_empty() => {
                s.warnings
                    .push(format!("STORAGE_RETRY_RECOVERED: {reason}"));
                Ok(s)
            }
            retry => match first {
                Ok(mut s) => {
                    s.warnings.push("STORAGE_RETRY_INCOMPLETE".into());
                    Ok(s)
                }
                Err(_) => Err(format!(
                    "STORAGE_RETRY_FAILED: {reason} / {}",
                    retry.err().unwrap_or_else(|| "EMPTY".into())
                )),
            },
        }
    } else {
        first
    };
    #[cfg(windows)]
    {
        use crate::storage_topology::{TopologySource, windows_source::LaunchTopologySource};
        let source = LaunchTopologySource;
        let profiles: Vec<_> = (0..32)
            .filter_map(crate::storage_topology::windows_source::query_profile)
            .collect();
        let devices = profiles.iter().map(|p| p.0.clone()).collect::<Vec<_>>();
        let mut snapshot = merge(powershell, &devices, &source.volumes())?;
        for d in &mut snapshot.disks {
            if let Some((_, seek, firmware)) =
                profiles.iter().find(|p| d.matches_native_device(&p.0))
            {
                if d.firmware.is_empty() {
                    d.firmware.clone_from(firmware);
                }
                if d.media == Media::Unknown
                    && *seek == Some(true)
                    && nvme_health::is_ata_bus(&d.bus)
                {
                    d.media = Media::Hdd;
                }
            }
        }
        for volume in &mut snapshot.volumes {
            if volume.ready && volume.free.is_none() && valid_letter(&volume.letter) {
                let root = PathBuf::from(format!("{}:\\", volume.letter));
                volume.free = crate::storage_benchmark::inspect_drive(&root)
                    .ok()
                    .map(|info| info.available_bytes);
            }
        }
        Ok(snapshot)
    }
    #[cfg(not(windows))]
    powershell
}

fn native_disk(device: &PhysicalDiskInfo) -> Disk {
    Disk {
        key: None,
        index: device.index,
        model: device.model.clone(),
        bus: device.bus_type.clone(),
        media: if device.is_ssd_like {
            Media::Ssd
        } else {
            Media::Unknown
        },
        direct: false,
        size: device.size_bytes,
        firmware: String::new(),
        health_state: "Unknown".into(),
        serial: device.serial.clone(),
    }
}

fn serial_conflict(left: &str, right: &str) -> bool {
    !left.trim().is_empty()
        && !right.trim().is_empty()
        && !left.trim().eq_ignore_ascii_case(right.trim())
}

pub(super) fn merge(
    provider: Result<Snapshot, String>,
    native_disks: &[PhysicalDiskInfo],
    native_volumes: &[VolumeInfo],
) -> Result<Snapshot, String> {
    let mut s = match provider {
        Ok(s) => s,
        Err(error) if native_disks.is_empty() => return Err(error),
        Err(error) => Snapshot {
            at: now(),
            warnings: vec![error, "FALLBACK:WINDOWS_NATIVE_STORAGE".into()],
            ..Snapshot::default()
        },
    };
    let mut conflicting = Vec::new();
    if !native_disks.is_empty() {
        s.warnings.push(format!(
            "SOURCE:WINDOWS_NATIVE_STORAGE:{}",
            native_disks.len()
        ));
    }
    for device in native_disks {
        if let Some(disk) = s.disks.iter_mut().find(|d| d.index == device.index) {
            if serial_conflict(&disk.serial, &device.serial)
                || (disk.size != 0 && device.size_bytes != 0 && disk.size != device.size_bytes)
            {
                disk.direct = false;
                conflicting.push(disk.index);
                s.warnings
                    .push(format!("DISK_{}:IDENTITY_CONFLICT", disk.index));
                continue;
            }
            if disk.model.is_empty() {
                disk.model.clone_from(&device.model);
            }
            if disk.serial.is_empty() {
                disk.serial.clone_from(&device.serial);
            }
            if disk.size == 0 {
                disk.size = device.size_bytes;
            }
            if disk.bus.is_empty() || disk.bus == "Unknown" || disk.bus == "SCSI" && !disk.direct {
                disk.bus.clone_from(&device.bus_type);
            }
            if disk.media == Media::Unknown && (device.is_ssd_like || disk.bus == "NVMe") {
                disk.media = Media::Ssd;
            }
        } else {
            s.disks.push(native_disk(device));
            s.warnings.push(format!(
                "FALLBACK:WINDOWS_NATIVE_STORAGE:DISK_{}",
                device.index
            ));
        }
    }
    for disk in &mut s.disks {
        if disk.bus.eq_ignore_ascii_case("NVMe") {
            disk.media = Media::Ssd;
        }
        if disk.key.is_none()
            && !disk.serial.trim().is_empty()
            && native_disks
                .iter()
                .filter(|d| {
                    !d.serial.trim().is_empty()
                        && d.serial.trim().eq_ignore_ascii_case(disk.serial.trim())
                })
                .count()
                == 1
            && native_disks.iter().any(|d| disk.matches_native_device(d))
        {
            disk.key = crate::content_hash::sha256(
                format!(
                    "native-storage:{}",
                    physical_disk_identity(&disk.physical())
                )
                .as_bytes(),
            )
            .ok();
        }
    }
    for volume in &mut s.volumes {
        if volume
            .disk_index
            .is_some_and(|index| conflicting.contains(&index))
        {
            volume.ready = false;
        }
    }
    for volume in native_volumes {
        let index = volume.physical_disk_index;
        let letter = volume.mount_point.trim_end_matches([':', '\\']);
        if !valid_letter(letter)
            || conflicting.contains(&index)
            || !s.disks.iter().any(|disk| disk.index == index)
        {
            continue;
        }
        if let Some(v) = s
            .volumes
            .iter_mut()
            .find(|v| v.letter.eq_ignore_ascii_case(letter))
        {
            if v.disk_index.is_some_and(|previous| previous != index) {
                v.ready = false;
                v.disk_index = None;
                v.disk_key = None;
                v.mapping = "NATIVE_EXTENT_CONFLICT".into();
                s.warnings.push("VOLUME:EXTENT_CONFLICT".into());
            } else if v.mapping != "PARTITION_GUID" {
                // Display and benchmark selection may use the read-only native
                // extent, while optimization still requires the Windows GUID.
                v.disk_index = Some(index);
                v.mapping = "NATIVE_SINGLE_EXTENT".into();
                v.ready = volume.writable;
            }
        } else {
            s.volumes.push(Volume {
                key: None,
                disk_key: None,
                disk_index: Some(index),
                offset: None,
                letter: letter.into(),
                partition_number: None,
                purpose: String::new(),
                fs: String::new(),
                size: None,
                free: None,
                ready: volume.writable,
                mapping: "NATIVE_SINGLE_EXTENT".into(),
                trim: Trim::default(),
            });
        }
    }
    s.disks.sort_by_key(|disk| disk.index);
    if s.disks.is_empty()
        && s.warnings.iter().any(|note| {
            note.starts_with("SOURCE:") && !note.starts_with("SOURCE:WINDOWS_NATIVE_STORAGE")
        })
    {
        return Err(s.warnings.join(" · "));
    }
    Ok(s)
}

pub(super) fn valid_letter(letter: &str) -> bool {
    matches!(letter.as_bytes(), [b'A'..=b'Z'])
}
