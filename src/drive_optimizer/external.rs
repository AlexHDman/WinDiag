//! Supported export only. Never read a pre-existing DiskInfo.txt or interpolate a device into a command.
use super::*;
use crate::portable_tools::{self as tools, CRYSTALDISKINFO, Tool, VICTORIA};
use std::{process::Child, sync::atomic::Ordering};
pub(super) fn kit() -> Result<PathBuf, String> {
    #[cfg(test)]
    if let Some(kit) = std::env::var_os("WSD_C8_KIT") {
        return Ok(PathBuf::from(kit));
    }
    let install = std::env::current_exe()
        .map_err(|_| "NO_EXE")?
        .parent()
        .ok_or("NO_DIR")?
        .to_owned();
    tools::selected_root(&install, &crate::app_paths::data_root(&install))
        .map_err(|_| "KIT_CONFIG".into())
}
pub(super) fn resolve(tool: Tool) -> Result<PathBuf, String> {
    let root = kit()?;
    let path = tools::Settings::load(&root)
        .map_err(|_| "KIT_CONFIG")?
        .path(&root, tool);
    if path.is_file() && tool.accepts_path(&path) {
        Ok(path)
    } else {
        Err("EXE_MISSING".into())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(super) struct Reading {
    pub source: String,
    pub mode: String,
    pub at: String,
    pub status: String,
    pub version: String,
    pub sha256: Option<String>,
    pub metrics: BTreeMap<String, String>,
    pub raw: BTreeMap<u8, String>,
}
impl Reading {
    pub fn unavailable(tool: Tool, why: &str) -> Self {
        Self {
            source: tool.name.into(),
            at: now(),
            status: why.into(),
            ..Self::default()
        }
    }
}
fn normalized(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_uppercase()
}
fn field<'a>(s: &'a str, keys: &[&str]) -> Option<&'a str> {
    let mut values = s.lines().filter_map(|l| {
        let (k, v) = l.split_once([':', '='])?;
        (keys.iter().any(|n| n.eq_ignore_ascii_case(k.trim())) && !v.trim().is_empty())
            .then(|| v.trim())
    });
    let first = values.next()?;
    values.next().is_none().then_some(first)
}
pub(super) fn parse(d: &Disk, b: &[u8], manual: bool) -> Result<Reading, String> {
    if d.fingerprint().is_none() {
        return Err("IDENTITY_UNVERIFIED".into());
    }
    let (text, _) = crate::ai_export::analysis_decode(b, "DiskInfo.txt")?;
    for line in text.lines() {
        if let Some(host) = field(
            line,
            &[
                "Host",
                "Hostname",
                "Computer Name",
                "Computer",
                "Имя компьютера",
            ],
        ) && !std::env::var("COMPUTERNAME").is_ok_and(|local| local.eq_ignore_ascii_case(host))
        {
            return Err("FOREIGN_HOST".into());
        }
    }
    let model = normalized(&d.model);
    let mut sections = Vec::new();
    let mut start = None;
    for (offset, line) in text.split_inclusive('\n').scan(0, |n, l| {
        let i = *n;
        *n += l.len();
        Some((i, l))
    }) {
        let line = line.trim();
        let marker = line.starts_with('(')
            && line.as_bytes().get(3) == Some(&b')')
            && line.as_bytes()[1..3].iter().all(u8::is_ascii_digit);
        if marker || field(line, &["Model", "Device model", "Модель"]).is_some() {
            if let Some(i) = start.take() {
                sections.push(&text[i..offset]);
            }
            if !marker {
                start = Some(offset)
            }
        }
    }
    if let Some(i) = start {
        sections.push(&text[i..])
    }
    let mut matching = sections.into_iter().filter(|s| {
        field(s, &["Model", "Device model", "Модель"]).is_some_and(|v| normalized(v) == model)
            && field(
                s,
                &[
                    "Serial Number",
                    "Serial number (S/N)",
                    "SN",
                    "S/N",
                    "Серийный номер",
                ],
            )
            .is_some_and(|v| v.eq_ignore_ascii_case(d.serial.trim()))
    });
    let s = matching.next().ok_or("MODEL_SERIAL_MISMATCH")?;
    if matching.next().is_some() {
        return Err("MULTIPLE_MATCHES".into());
    }
    if let Some(f) = field(s, &["Firmware", "FW", "Прошивка"])
        && !d.firmware.is_empty()
        && !f.eq_ignore_ascii_case(&d.firmware)
    {
        return Err("FIRMWARE_MISMATCH".into());
    }
    if let Some(n) = field(s, &["Disk Size", "Capacity"])
        && n.contains(" GB")
        && d.size > 0
        && let Ok(gb) = n
            .split_whitespace()
            .next()
            .unwrap_or("")
            .replace(',', ".")
            .parse::<f64>()
        && (gb - d.size as f64 / 1e9).abs() > 0.15
    {
        return Err("CAPACITY_MISMATCH".into());
    }
    let tool = if manual { VICTORIA } else { CRYSTALDISKINFO };
    let mut r = Reading {
        source: tool.name.into(),
        mode: if manual { "MANUAL" } else { "COPY_EXIT" }.into(),
        at: now(),
        status: "MATCH_MODEL_SERIAL".into(),
        sha256: crate::content_hash::sha256(b).ok(),
        ..Reading::default()
    };
    for (k, names) in [
        ("°C", ["Temperature", "Температура"]),
        ("Hours", ["Power On Hours", "Наработка"]),
        ("Cycles", ["Power On Count", "Включений"]),
        ("RPM", ["Rotation Rate", "Обороты"]),
        ("Read GB", ["Total Host Reads", "Всего прочитано"]),
        ("Written GB", ["Total Host Writes", "Всего записано"]),
    ] {
        if let Some(v) = field(s, &names)
            && let Some(v) = v
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
        {
            r.metrics.insert(k.into(), v.to_string());
        }
    }
    if let Some(label) = field(s, &["Health Status", "SMART status", "Состояние"]) {
        let label = label.to_lowercase();
        for (tag, words) in [
            ("BAD", ["bad", "плох"]),
            ("CAUTION", ["caution", "тревог"]),
            ("GOOD", ["good", "хорош"]),
        ] {
            if words.iter().any(|w| label.contains(w)) {
                r.metrics.insert("Health".into(), tag.into());
                break;
            }
        }
    }
    let mut raw = None;
    for line in s.lines() {
        let a: Vec<_> = line.split_whitespace().collect();
        if a.is_empty() {
            continue;
        }
        if a[0].eq_ignore_ascii_case("ID") {
            raw = a
                .iter()
                .position(|v| v.to_ascii_lowercase().starts_with("raw"))
                .map(|i| (i, !manual || line.to_lowercase().contains("hex")));
            continue;
        }
        if line.starts_with("--") {
            raw = None;
        }
        let Some((col, hex)) = raw else { continue };
        let Ok(id) = u8::from_str_radix(a[0], if manual { 10 } else { 16 }) else {
            continue;
        };
        let Some(value) = a.get(col) else {
            return Err("TRUNCATED_ROW".into());
        };
        let Ok(n) = u128::from_str_radix(
            value.trim_start_matches("0x"),
            if hex || value.starts_with("0x") {
                16
            } else {
                10
            },
        ) else {
            continue;
        };
        if r.raw.insert(id, n.to_string()).is_some() {
            return Err("DUPLICATE_ROWS".into());
        }
        let metric = if d.bus.eq_ignore_ascii_case("NVMe") {
            match id {
                1 => "Critical warning",
                3 => "Spare %",
                5 => "Used %",
                12 => "Cycles",
                13 => "Hours",
                14 => "Unsafe shutdowns",
                15 => "MEDIA_DATA_INTEGRITY",
                16 => "ERROR_LOG_ENTRIES",
                _ => continue,
            }
        } else {
            match id {
                5 => "REALLOCATED",
                197 => "PENDING",
                198 => "UNCORRECTABLE",
                199 => "INTERFACE_CRC",
                _ => continue,
            }
        };
        r.metrics.insert(metric.into(), n.to_string());
    }
    if let Some(bytes) =
        ata_smart::host_writes(&d.model, r.raw.get(&241).and_then(|s| s.parse().ok()))
    {
        // CDI "GB" totals can use binary units. Compare the raw counter in the native unit.
        r.metrics
            .insert("Written GB".into(), (bytes / 1_000_000_000).to_string());
    }
    if r.metrics.is_empty() {
        return Err("NO_MEASUREMENTS".into());
    }
    if r.raw.is_empty() {
        r.status = "PARTIAL_NO_ATTRIBUTES".into()
    }
    Ok(r)
}
pub(super) fn ingest(
    d: &Disk,
    path: &Path,
    since: SystemTime,
    manual: bool,
) -> Result<Reading, String> {
    use std::io::Read;
    let fail = |_: std::io::Error| "REPORT_IO".to_string();
    let meta = fs::symlink_metadata(path).map_err(fail)?;
    if !meta.is_file()
        || meta.modified().map_err(fail)? < since
        || meta.len() == 0
        || meta.len() > 4_194_304
    {
        return Err("STALE_OR_INVALID_REPORT".into());
    }
    let file = fs::File::open(path).map_err(fail)?;
    let mut bytes = Vec::new();
    (&file)
        .take(meta.len() + 1)
        .read_to_end(&mut bytes)
        .map_err(fail)?;
    if bytes.len() as u64 != meta.len()
        || file.metadata().map_err(fail)?.modified().map_err(fail)?
            != meta.modified().map_err(fail)?
    {
        return Err("REPORT_CHANGED".into());
    }
    parse(d, &bytes, manual)
}
#[cfg(windows)]
fn already(path: &Path) -> bool {
    use windows_sys::Win32::{Foundation::*, System::Diagnostics::ToolHelp::*};
    let basename = path.file_name().unwrap_or_default().to_string_lossy();
    // Toolhelp provides a snapshot. Never claim, close or move a pre-existing process.
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return true;
        }
        let mut p: PROCESSENTRY32W = std::mem::zeroed();
        p.dwSize = std::mem::size_of_val(&p) as _;
        let mut ok = Process32FirstW(h, &mut p);
        let mut found = ok == 0;
        while ok != 0 {
            let name = String::from_utf16_lossy(
                &p.szExeFile[..p
                    .szExeFile
                    .iter()
                    .position(|v| *v == 0)
                    .unwrap_or(p.szExeFile.len())],
            );
            if name.eq_ignore_ascii_case(&basename) {
                found = true;
                break;
            }
            ok = Process32NextW(h, &mut p);
        }
        CloseHandle(h);
        found
    }
}
#[cfg(not(windows))]
fn already(_: &Path) -> bool {
    true
}
fn start(path: &Path, export: bool) -> Result<Child, String> {
    let mut cmd = Command::new(path);
    cmd.current_dir(path.parent().ok_or("NO_DIR")?);
    if export {
        cmd.arg("/CopyExit");
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    cmd.spawn()
        .map_err(|e| format!("START_ERROR_{}", e.raw_os_error().unwrap_or_default()))
}
pub(super) fn version(path: &Path) -> String {
    #[cfg(windows)]
    unsafe {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::*;
        let name = path
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect::<Vec<_>>();
        let n = GetFileVersionInfoSizeW(name.as_ptr(), std::ptr::null_mut());
        if n > 0 && n < 2_000_000 {
            let mut buf = vec![0u8; n as usize];
            let mut info = std::ptr::null_mut();
            let mut len = 0;
            if GetFileVersionInfoW(name.as_ptr(), 0, n, buf.as_mut_ptr().cast()) != 0
                && VerQueryValueW(
                    buf.as_ptr().cast(),
                    [92u16, 0].as_ptr(),
                    &mut info,
                    &mut len,
                ) != 0
                && len as usize >= std::mem::size_of::<VS_FIXEDFILEINFO>()
            {
                let v = std::ptr::read_unaligned(info.cast::<VS_FIXEDFILEINFO>());
                return format!(
                    "{}.{}.{}.{}",
                    v.dwFileVersionMS >> 16,
                    v.dwFileVersionMS & 65535,
                    v.dwFileVersionLS >> 16,
                    v.dwFileVersionLS & 65535
                );
            }
        }
    }
    String::new()
}
// Track the exact files created by this run. Never recurse through links, or delete an existing customer folder.
fn copy_resources(src: &Path, to: &Path, depth: u8, budget: &mut u64) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    #[cfg(windows)]
    use std::os::windows::fs::MetadataExt;
    let meta = fs::symlink_metadata(src)?;
    #[cfg(windows)]
    if meta.file_attributes() & 0x400 != 0 {
        return Err(ErrorKind::InvalidData.into());
    }
    if meta.is_symlink() || depth > 9 {
        return Err(ErrorKind::InvalidData.into());
    }
    if meta.is_file() {
        *budget = budget
            .checked_sub(meta.len() + 1)
            .ok_or_else(|| Error::from(ErrorKind::InvalidData))?;
        fs::copy(src, to)?;
    } else if meta.is_dir() {
        fs::create_dir(to)?;
        for ent in fs::read_dir(src)? {
            let ent = ent?;
            copy_resources(&ent.path(), &to.join(ent.file_name()), depth + 1, budget)?
        }
    }
    Ok(())
}
pub(super) fn collect(d: &Disk, cancel: &AtomicBool) -> Result<Reading, String> {
    let path = resolve(CRYSTALDISKINFO)?;
    if cancel.load(Ordering::Relaxed) {
        return Err("CANCELLED".into());
    }
    if already(&path) {
        return Err("EXISTING_INSTANCE".into());
    }
    let root = std::env::temp_dir().join(format!(
        "WinDiag-CDI-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    fs::create_dir(&root).map_err(|_| "TEMP_CREATE")?;
    let exe = root.join("DiskInfo64.exe");
    let result = (|| {
        fs::copy(&path, &exe).map_err(|_| "TEMP_COPY")?;
        let resources = path.parent().ok_or("NO_DIR")?.join("CdiResource");
        copy_resources(
            &resources,
            &root.join("CdiResource"),
            0,
            &mut (128 * 1024 * 1024),
        )
        .map_err(|_| "CDI_RESOURCE_MISSING_OR_UNSAFE")?;
        if cancel.load(Ordering::Relaxed) {
            return Err("CANCELLED".into());
        }
        let since = SystemTime::now();
        let mut child = start(&exe, true)?;
        let timer = Instant::now();
        loop {
            if let Some(rc) = child.try_wait().map_err(|_| "WAIT")? {
                if !rc.success() {
                    return Err(format!("EXIT_{rc}"));
                }
                break;
            }
            if cancel.load(Ordering::Relaxed) || timer.elapsed() > Duration::from_secs(40) {
                // This is an isolated, read-only export child, never an interactive customer instance.
                let _ = child.kill();
                let _ = child.wait();
                return Err(if cancel.load(Ordering::Relaxed) {
                    "CANCELLED"
                } else {
                    "TIMEOUT"
                }
                .into());
            }
            std::thread::sleep(Duration::from_millis(120))
        }
        let mut value = ingest(d, &root.join("DiskInfo.txt"), since, false)?;
        value.version = version(&path);
        Ok(value)
    })();
    for name in [
        "DiskInfo.txt",
        "DiskInfo.ini",
        "DiskInfo64.exe",
        "DiskInfo64.ini",
    ] {
        let _ = fs::remove_file(root.join(name));
    }
    let _ = fs::remove_dir_all(root.join("CdiResource"));
    let _ = fs::remove_dir(root);
    result
}
#[derive(Default)]
pub(super) struct Workspace {
    pub children: Vec<(String, Child)>,
    pub events: Vec<String>,
    pub request: Option<Instant>,
    pub anchor: Option<(String, SystemTime)>,
}
impl Workspace {
    pub fn open(&mut self, d: &Disk) {
        self.open_tools(d, &[CRYSTALDISKINFO, VICTORIA]);
    }
    pub fn open_tools(&mut self, d: &Disk, tools: &[Tool]) {
        self.poll();
        self.events.clear();
        self.anchor = d.fingerprint().map(|key| (key, SystemTime::now()));
        for &t in tools {
            match resolve(t).and_then(|p| {
                if already(&p) {
                    Err("EXISTING_INSTANCE".into())
                } else {
                    start(&p, false)
                }
            }) {
                Ok(c) => {
                    self.events.push(format!("{} · PID {}", t.name, c.id()));
                    self.children.push((t.name.into(), c))
                }
                Err(e) => self.events.push(format!("{} · {e}", t.name)),
            }
        }
        self.request = Some(Instant::now())
    }
    pub fn poll(&mut self) {
        self.children.retain_mut(|(name, c)| match c.try_wait() {
            Ok(Some(rc)) => {
                self.events.push(format!("{name}: {rc}"));
                false
            }
            _ => true,
        });
        if let Some(start) = self.request
            && start.elapsed() > Duration::from_millis(700)
        {
            #[cfg(windows)]
            if arrange(&self.children) || start.elapsed() > Duration::from_secs(9) {
                self.request = None
            }
        }
    }
}
#[cfg(windows)]
fn arrange(children: &[(String, Child)]) -> bool {
    use windows_sys::Win32::{Foundation::*, Graphics::Gdi::*, UI::WindowsAndMessaging::*};
    // Delphi exposes a visible TApplication owner. Its TFm is the actual
    // drive view, even when an informational startup dialog is on top.
    struct Search {
        pid: u32,
        victoria: bool,
        best: HWND,
        area: i64,
    }
    unsafe extern "system" fn find(h: HWND, l: LPARAM) -> i32 {
        unsafe {
            let query = &mut *(l as *mut Search);
            let mut pid = 0;
            GetWindowThreadProcessId(h, &mut pid);
            if pid != query.pid || IsWindowVisible(h) == 0 || IsIconic(h) != 0 {
                return 1;
            }
            let mut buf = [0u16; 128];
            let n = GetClassNameW(h, buf.as_mut_ptr(), buf.len() as i32);
            let class = String::from_utf16_lossy(&buf[..n.max(0) as usize]);
            if class == "TApplication"
                || (query.victoria && class != "TFm")
                || (!query.victoria && !GetWindow(h, GW_OWNER).is_null())
            {
                return 1;
            }
            let mut r: RECT = std::mem::zeroed();
            if GetWindowRect(h, &mut r) != 0 {
                let w = r.right - r.left;
                let hgt = r.bottom - r.top;
                let area = i64::from(w) * i64::from(hgt);
                if w > 300 && hgt > 205 && area > query.area {
                    query.best = h;
                    query.area = area;
                }
            }
            1
        }
    }
    unsafe fn window(pid: u32, victoria: bool) -> HWND {
        let mut query = Search {
            pid,
            victoria,
            best: std::ptr::null_mut(),
            area: 0,
        };
        unsafe { EnumWindows(Some(find), (&mut query as *mut Search) as isize) };
        query.best
    }
    if children.is_empty() {
        return true;
    }
    unsafe {
        let me = window(std::process::id(), false);
        if me.is_null() {
            return false;
        }
        let mut m: MONITORINFO = std::mem::zeroed();
        m.cbSize = std::mem::size_of_val(&m) as _;
        if GetMonitorInfoW(MonitorFromWindow(me, MONITOR_DEFAULTTONEAREST), &mut m) == 0 {
            return false;
        }
        let r = m.rcWork;
        let w = r.right - r.left;
        let h = r.bottom - r.top;
        let right = (w * 2 / 5).max(610);
        let left = w - right;
        if left < 850 || h < 870 {
            return true;
        }
        let place = |hwnd, x, y, w, h| {
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                x,
                y,
                w,
                h,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        };
        let mut assigned = 0;
        for (name, c) in children {
            let ext = window(c.id(), name == VICTORIA.name);
            if !ext.is_null() {
                let y = if name == VICTORIA.name { h / 2 } else { 0 };
                place(ext, r.left + left, r.top + y, right, h / 2);
                assigned += 1
            }
        }
        if assigned > 0 && IsZoomed(me) == 0 {
            place(me, r.left, r.top, left, h)
        }
        assigned == children.len()
    }
}
