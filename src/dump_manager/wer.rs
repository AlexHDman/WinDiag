use serde::Serialize;
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{self, Read},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf, Prefix},
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
};

const MAX_DIRECTORIES: usize = 128;
const MAX_REPORT_BYTES: u64 = 128 * 1024;

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(super) struct Details {
    pub store: &'static str,
    pub event: String,
    pub application: Option<String>,
    pub version: Option<String>,
    pub module: Option<String>,
    pub exception: Option<String>,
    pub time: Option<String>,
    #[serde(skip)]
    pub report_id: Option<String>,
    #[serde(skip)]
    pub dump_path: Option<String>,
}

#[derive(Default)]
pub(super) struct Inventory {
    pub found: u32,
    pub coverage: &'static str,
    pub details: Vec<Details>,
}

pub(super) fn plain_directory(path: &Path) -> io::Result<()> {
    if !matches!(
        path.components().next(),
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    ) || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(io::Error::other("not a local absolute directory"));
    }
    if let Some(Component::Prefix(prefix)) = path.components().next() {
        let drive = match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
            _ => return Err(io::Error::other("not a local drive")),
        };
        let root = [u16::from(drive), b':' as u16, b'\\' as u16, 0];
        // SAFETY: the drive root is an initialized, NUL-terminated buffer.
        if unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) } == 4 {
            return Err(io::Error::other(
                "network shares are not opened by IntelliBSOD",
            ));
        }
    }
    for ancestor in path.ancestors().filter(|name| name.has_root()) {
        let metadata = fs::symlink_metadata(ancestor)?;
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::other("not a plain directory"));
        }
    }
    Ok(())
}

fn read_report(path: &Path, store: &'static str) -> io::Result<Details> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || metadata.len() > MAX_REPORT_BYTES
    {
        return Err(io::Error::other("unsupported WER file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_REPORT_BYTES + 1).read_to_end(&mut bytes)?;
    parse(&bytes, store).ok_or_else(|| io::Error::other("unrecognized WER metadata"))
}

pub(super) fn collect() -> Inventory {
    let dirs = [
        ("ProgramData", ["System archive", "System queue"]),
        ("LOCALAPPDATA", ["User archive", "User queue"]),
    ];
    let mut result = Inventory::default();
    let mut limited = false;
    for (env, stores) in dirs {
        let Some(base) = std::env::var_os(env).map(PathBuf::from) else {
            limited = true;
            continue;
        };
        let root = base.join("Microsoft/Windows/WER");
        for (name, store) in ["ReportArchive", "ReportQueue"].into_iter().zip(stores) {
            limited |= collect_store(&root.join(name), store, &mut result);
        }
    }
    result.details.sort();
    result.coverage = match (limited, result.found) {
        (true, _) => "PARTIAL",
        (false, 0) => "ABSENT",
        (false, _) => "AVAILABLE",
    };
    result
}

fn collect_store(root: &Path, store: &'static str, result: &mut Inventory) -> bool {
    let dir = match plain_directory(root).and_then(|()| fs::read_dir(root)) {
        Ok(dir) => dir,
        Err(err) => return err.kind() != io::ErrorKind::NotFound,
    };
    let mut limited = false;
    for (index, entry) in dir.enumerate() {
        if index >= MAX_DIRECTORIES {
            return true;
        }
        let Ok(entry) = entry else {
            limited = true;
            continue;
        };
        let Ok(kind) = entry.file_type() else {
            limited = true;
            continue;
        };
        if !kind.is_dir() && !kind.is_symlink() {
            continue;
        }
        let path = entry.path();
        if plain_directory(&path).is_err() {
            limited = true;
            continue;
        }
        match read_report(&path.join("Report.wer"), store) {
            Ok(details) => {
                result.found += 1;
                result.details.push(details);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {
                result.found += 1;
                limited = true;
            }
        }
    }
    limited
}

fn parse(bytes: &[u8], store: &'static str) -> Option<Details> {
    if bytes.len() as u64 > MAX_REPORT_BYTES {
        return None;
    }
    let (text, _) = crate::ai_export::analysis_decode(bytes, "Report.wer").ok()?;
    let fields: BTreeMap<_, _> = text
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    let field = |key: &str| fields.get(key).map(|value| value.trim());
    let event = field("EventType").filter(|value| {
        !value.is_empty()
            && value.len() <= 60
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })?;
    let signature = |names: &[&str]| {
        (0..16).find_map(|index| {
            let name = format!("Sig[{index}].Name");
            names
                .contains(&field(&name)?)
                .then(|| field(&format!("Sig[{index}].Value")))
                .flatten()
        })
    };
    let filename = |value: &str| {
        let name = Path::new(value).file_name()?.to_str()?;
        let suffix = name.rsplit_once('.')?.1;
        (name.len() <= 200
            && !name.chars().any(char::is_control)
            && !name.contains([':', '@'])
            && ["exe", "dll", "sys"]
                .iter()
                .any(|ext| suffix.eq_ignore_ascii_case(ext)))
        .then(|| name.to_owned())
    };
    let version = signature(&["Application Version", "Версия приложения"])
        .or_else(|| field("AppVersion"))
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 64
                && value.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        })
        .map(str::to_owned);
    let exception = signature(&["Exception Code", "Код исключения"])
        .map(|value| value.strip_prefix("0x").unwrap_or(value))
        .filter(|code| {
            !code.is_empty() && code.len() <= 8 && code.bytes().all(|b| b.is_ascii_hexdigit())
        })
        .map(|code| format!("0x{}", code.to_ascii_uppercase()));
    Some(Details {
        store,
        event: event.to_owned(),
        application: signature(&["Application Name", "Имя приложения"])
            .and_then(filename)
            .or_else(|| field("AppName").and_then(filename)),
        version,
        module: signature(&["Fault Module Name", "Имя модуля с ошибкой"]).and_then(filename),
        exception,
        time: field("EventTime")
            .and_then(|v| v.parse::<u64>().ok())
            .and_then(super::time::ticks_to_unix)
            .map(|t| format!("unix:{t}")),
        report_id: field("ReportIdentifier")
            .filter(|v| v.len() <= 80 && !v.contains(' '))
            .map(str::to_owned),
        dump_path: fields.iter().find_map(|(key, value)| {
            (key.starts_with("File[")
                && key.ends_with(".Path")
                && value.to_ascii_lowercase().ends_with(".dmp"))
            .then(|| value.trim().to_owned())
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_utf16_wer_without_exporting_paths_or_identifiers() {
        let source = concat!(
            "EventType=APPCRASH\r\n",
            "Sig[0].Name=Application Name\r\nSig[0].Value=C:\\Users\\example\\test.exe\r\n",
            "Sig[1].Name=Application Version\r\nSig[1].Value=10.2.3.4\r\n",
            "Sig[3].Name=Fault Module Name\r\nSig[3].Value=fixture.dll\r\n",
            "Sig[6].Name=Exception Code\r\nSig[6].Value=c0000005\r\n",
            "ReportIdentifier=unrelated-fixture-value\r\n"
        );
        let bytes: Vec<_> = [0xff, 0xfe]
            .into_iter()
            .chain(source.encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        let report = parse(&bytes, "User archive").unwrap();
        assert_eq!(report.application.as_deref(), Some("test.exe"));
        assert_eq!(report.version.as_deref(), Some("10.2.3.4"));
        assert_eq!(report.module.as_deref(), Some("fixture.dll"));
        assert_eq!(report.exception.as_deref(), Some("0xC0000005"));
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("unrelated-fixture-value") && !json.contains("example"));
    }

    #[test]
    fn metadata_absence_and_size_limits_are_explicit() {
        let report = parse(b"EventType=AppHangB1\n", "System queue").unwrap();
        assert!(report.application.is_none() && report.exception.is_none());
        assert!(parse(b"AppName=example.exe", "System queue").is_none());
        assert!(parse(&vec![0; MAX_REPORT_BYTES as usize + 1], "User archive").is_none());
    }
}
