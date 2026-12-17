//! Read-only public GitHub Releases metadata. No API credentials or auto-installer.
use powerlab_core::json::Json;
use std::{
    io::Read,
    process::{Command, Stdio},
    sync::{OnceLock, atomic::AtomicBool},
    time::Duration,
};

pub const RELEASES_PAGE: &str = "https://github.com/AlexHDman/WinDiag/releases";
const API: &str = "https://api.github.com/repos/AlexHDman/WinDiag/releases/latest";
const LIST: &str = "https://api.github.com/repos/AlexHDman/WinDiag/releases?per_page=20";
const LIMIT: usize = 512 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relation {
    Current,
    Update,
    Ahead,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Record {
    pub tag: String,
    pub published: String,
    pub notes: String,
    pub page: String,
    pub download: Option<String>,
    pub relation: Relation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Connection,
    Timeout,
    RateLimit,
    Invalid,
    Http(u16),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub enum Release {
    #[default]
    Unchecked,
    Checking,
    NoPublished,
    NoStable,
    Stable(Record),
    Error(Failure),
}

fn text(ru: bool, a: &'static str, b: &'static str) -> &'static str {
    if ru { a } else { b }
}

impl Release {
    pub fn text(&self, ru: bool) -> String {
        match self {
            Self::Unchecked => text(ru, "Ещё не проверено", "Not checked yet").into(),
            Self::Checking => text(ru, "Проверка…", "Checking…").into(),
            Self::NoPublished => {
                text(ru, "Нет опубликованных выпусков", "No published releases").into()
            }
            Self::NoStable => text(ru, "Нет стабильных выпусков", "No stable releases").into(),
            Self::Stable(r) => {
                let condition = match r.relation {
                    Relation::Current => text(ru, "актуальна", "up to date"),
                    Relation::Update => text(ru, "доступно обновление", "update available"),
                    Relation::Ahead => text(
                        ru,
                        "установленная версия новее",
                        "installed version is newer",
                    ),
                };
                format!("{} · {condition}", r.tag)
            }
            Self::Error(Failure::Connection) => text(
                ru,
                "GitHub недоступен. Проверь подключение",
                "Could not reach GitHub. Check the connection",
            )
            .into(),
            Self::Error(Failure::Timeout) => {
                text(ru, "GitHub не ответил вовремя", "GitHub request timed out").into()
            }
            Self::Error(Failure::RateLimit) => text(
                ru,
                "Исчерпан лимит запросов GitHub. Повтори позже",
                "GitHub rate limit reached. Try again later",
            )
            .into(),
            Self::Error(Failure::Invalid) => text(
                ru,
                "Не удалось прочитать ответ GitHub",
                "Could not read the GitHub response",
            )
            .into(),
            Self::Error(Failure::Http(status)) => format!(
                "{} (HTTP {status})",
                text(ru, "Ошибка GitHub", "GitHub error")
            ),
        }
    }
}

fn version(raw: &str) -> Option<[u32; 3]> {
    let s = raw.strip_prefix('v').unwrap_or(raw);
    let pieces: Vec<_> = s.split('.').collect();
    if !(2..=3).contains(&pieces.len()) || s.len() > 30 {
        return None;
    }
    let mut components = [0; 3];
    for (component, piece) in components.iter_mut().zip(pieces) {
        if piece.is_empty() || !piece.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *component = piece.parse().ok()?;
    }
    Some(components)
}

pub fn installed() -> &'static str {
    if cfg!(feature = "satin-soft") {
        return crate::APP_VERSION;
    }
    static VERSION: OnceLock<String> = OnceLock::new();
    VERSION.get_or_init(|| {
        #[cfg(windows)]
        if let Some(v) = std::env::current_exe()
            .ok()
            .and_then(|path| pe_version(&path))
        {
            return if v[2] == 0 {
                format!("{}.{}", v[0], v[1])
            } else {
                format!("{}.{}.{}", v[0], v[1], v[2])
            };
        }
        crate::APP_VERSION.to_owned()
    })
}

#[cfg(windows)]
fn pe_version(path: &std::path::Path) -> Option<[u32; 3]> {
    use std::{ffi::c_void, os::windows::ffi::OsStrExt, ptr::null_mut};
    #[link(name = "version")]
    unsafe extern "system" {
        fn GetFileVersionInfoSizeW(file: *const u16, handle: *mut u32) -> u32;
        fn GetFileVersionInfoW(file: *const u16, handle: u32, size: u32, data: *mut c_void) -> i32;
        fn VerQueryValueW(
            block: *const c_void,
            sub: *const u16,
            result: *mut *mut c_void,
            length: *mut u32,
        ) -> i32;
    }
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut unused = 0;
    // Read the fixed file version resource of the running PE, not a network value.
    let size = unsafe { GetFileVersionInfoSizeW(name.as_ptr(), &mut unused) };
    if !(52..=1024 * 1024).contains(&size) {
        return None;
    }
    let mut data = vec![0u32; size.div_ceil(4) as usize];
    let mut ptr = null_mut();
    let mut len = 0;
    let root = [u16::from(b'\\'), 0];
    unsafe {
        if GetFileVersionInfoW(name.as_ptr(), 0, size, data.as_mut_ptr().cast()) == 0
            || VerQueryValueW(data.as_ptr().cast(), root.as_ptr(), &mut ptr, &mut len) == 0
            || len < 52
            || ptr.is_null()
        {
            return None;
        }
        let fixed = ptr.cast::<u32>();
        if fixed.read_unaligned() != 0xFEEF04BD {
            return None;
        }
        let high = fixed.add(2).read_unaligned();
        let low = fixed.add(3).read_unaligned();
        Some([high >> 16, high & 0xffff, low >> 16])
    }
}

fn string<'a>(value: &'a Json, key: &str) -> &'a str {
    value.get(key).and_then(Json::as_str).unwrap_or("")
}

fn stable(value: &Json, current: &str) -> Result<Record, Failure> {
    if value.get("draft") != Some(&Json::Bool(false))
        || value.get("prerelease") != Some(&Json::Bool(false))
    {
        return Err(Failure::Invalid);
    }
    let tag = string(value, "tag_name");
    let published = version(tag).ok_or(Failure::Invalid)?;
    let base = if current == "1.47a" && cfg!(feature = "satin-soft") {
        "1.47"
    } else {
        current
    };
    let current = version(base).ok_or(Failure::Invalid)?;
    let relation = match published.cmp(&current) {
        std::cmp::Ordering::Less => Relation::Ahead,
        std::cmp::Ordering::Equal => Relation::Current,
        std::cmp::Ordering::Greater => Relation::Update,
    };
    let page = format!("{RELEASES_PAGE}/tag/{tag}");
    if string(value, "html_url") != page {
        return Err(Failure::Invalid);
    }
    let expected = format!("{RELEASES_PAGE}/download/{tag}/WinDiag.exe");
    let download = value
        .get("assets")
        .and_then(Json::as_array)
        .and_then(|assets| {
            let mut files = assets.iter().filter(|a| string(a, "name") == "WinDiag.exe");
            let first = files.next()?;
            (files.next().is_none()
                && string(first, "state") == "uploaded"
                && string(first, "browser_download_url") == expected)
                .then_some(expected)
        });
    let raw_date = string(value, "published_at");
    let date = raw_date
        .get(..10)
        .filter(|date| {
            date.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 4 | 7) {
                    b == b'-'
                } else {
                    b.is_ascii_digit()
                }
            })
        })
        .unwrap_or("");
    let notes = string(value, "body")
        .lines()
        .map(|line| line.trim().trim_start_matches(['#', '-', '*', ' ']))
        .filter(|line| !line.is_empty())
        .take(3)
        .collect::<Vec<_>>()
        .join("\n");
    let mut notes = notes.chars().filter(|c| *c == '\n' || !c.is_control());
    let mut short = notes.by_ref().take(320).collect::<String>();
    if notes.next().is_some() {
        short.push('…');
    }
    Ok(Record {
        tag: tag.to_owned(),
        published: date.to_owned(),
        notes: short,
        page,
        download,
        relation,
    })
}

fn parse_latest(body: &str, installed: &str) -> Release {
    match Json::parse(body)
        .ok()
        .and_then(|j| stable(&j, installed).ok())
    {
        Some(value) => Release::Stable(value),
        None => Release::Error(Failure::Invalid),
    }
}

fn parse_listing(body: &str, installed: &str) -> Release {
    let Ok(Json::Array(entries)) = Json::parse(body) else {
        return Release::Error(Failure::Invalid);
    };
    let mut published = false;
    let mut best: Option<([u32; 3], Record)> = None;
    for value in &entries {
        match (value.get("draft"), value.get("prerelease")) {
            (Some(Json::Bool(true)), _) => continue,
            (Some(Json::Bool(false)), Some(Json::Bool(true))) => {
                published = true;
                continue;
            }
            (Some(Json::Bool(false)), Some(Json::Bool(false))) => published = true,
            _ => return Release::Error(Failure::Invalid),
        }
        let Ok(candidate) = stable(value, installed) else {
            return Release::Error(Failure::Invalid);
        };
        if let Some(v) = version(&candidate.tag)
            && best.as_ref().is_none_or(|(previous, _)| v > *previous)
        {
            best = Some((v, candidate));
        }
    }
    match best {
        Some((_, r)) => Release::Stable(r),
        None if published => Release::NoStable,
        None => Release::NoPublished,
    }
}

enum Reply {
    Body(String),
    Missing,
}

fn http_status(code: u16) -> Result<Reply, Failure> {
    match code {
        404 => Ok(Reply::Missing),
        429 => Err(Failure::RateLimit),
        _ => Err(Failure::Http(code)),
    }
}

fn envelope(value: &str) -> Result<Reply, Failure> {
    let (tag, body) = value.split_once('\n').ok_or(Failure::Invalid)?;
    match tag.trim_end() {
        "WSD_HTTP 200" => Ok(Reply::Body(body.to_owned())),
        "WSD_TIMEOUT" => Err(Failure::Timeout),
        "WSD_RATE" => Err(Failure::RateLimit),
        "WSD_NETWORK" => Err(Failure::Connection),
        "WSD_INVALID" => Err(Failure::Invalid),
        raw => http_status(
            raw.strip_prefix("WSD_HTTP ")
                .and_then(|s| s.parse().ok())
                .ok_or(Failure::Invalid)?,
        ),
    }
}

fn request(url: &str) -> Result<Reply, Failure> {
    let script = format!(
        "{}\n$url='{}'\n$limit={LIMIT}\n{}",
        crate::ps_exec::PS_PRELUDE,
        url,
        r#"
$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$request=[Net.HttpWebRequest]::Create([Uri]$url)
$request.AllowAutoRedirect=$false
$request.UseDefaultCredentials=$false
$request.Timeout=8000
$request.ReadWriteTimeout=8000
$request.UserAgent='EXPC-WinDiag'
$request.Accept='application/vnd.github+json'
$request.Headers['X-GitHub-Api-Version']='2022-11-28'
try { $res=$request.GetResponse() }
catch [Net.WebException] {
    $errorResponse=$_.Exception.Response
    if ($errorResponse) {
        try {
            $code=[int]$errorResponse.StatusCode
            $rate = ($code -eq 429)
            if ($code -eq 403) {
                $rate = ($errorResponse.Headers['X-RateLimit-Remaining'] -eq '0' -or $errorResponse.Headers['Retry-After'])
                if (-not $rate) {
                    try {
                        $failureStream=$errorResponse.GetResponseStream()
                        try {
                            $scratch=New-Object byte[] 4096
                            $n=$failureStream.Read($scratch,0,$scratch.Length)
                            $hint=[Text.Encoding]::UTF8.GetString($scratch,0,$n)
                            $rate=($hint -match '(?i)rate.limit')
                        } finally { if ($failureStream) { $failureStream.Dispose() } }
                    } catch {}
                }
            }
            if ($rate) { [Console]::WriteLine('WSD_RATE') }
            else { [Console]::WriteLine("WSD_HTTP $code") }
        } finally { $errorResponse.Dispose() }
    } elseif ($_.Exception.Status -eq [Net.WebExceptionStatus]::Timeout) {
        [Console]::WriteLine('WSD_TIMEOUT')
    } else { [Console]::WriteLine('WSD_NETWORK') }
    return
}
try {
    if ([int]$res.StatusCode -ne 200) {
        [Console]::WriteLine("WSD_HTTP $([int]$res.StatusCode)")
        return
    }
    $stream=$res.GetResponseStream()
    $wrapped=[IO.MemoryStream]::new()
    $buf=New-Object byte[] 8192
    try {
        while (($n=$stream.Read($buf,0,$buf.Length)) -gt 0) {
            if ($wrapped.Length+$n -gt $limit) { [Console]::WriteLine('WSD_INVALID'); return }
            $wrapped.Write($buf,0,$n)
        }
        [Console]::WriteLine('WSD_HTTP 200')
        [Console]::Out.Flush()
        $output=[Console]::OpenStandardOutput()
        $wrapped.WriteTo($output)
        $output.Flush()
    } catch {
        $problem=$_.Exception
        while ($problem.InnerException) { $problem=$problem.InnerException }
        if (($problem -is [Net.WebException] -and $problem.Status -eq [Net.WebExceptionStatus]::Timeout) -or
            ($problem -is [Net.Sockets.SocketException] -and $problem.SocketErrorCode -eq [Net.Sockets.SocketError]::TimedOut)) {
            [Console]::WriteLine('WSD_TIMEOUT')
        } else { [Console]::WriteLine('WSD_NETWORK') }
    }
    finally { $stream.Dispose(); $wrapped.Dispose() }
} finally { $res.Dispose() }
"#,
    );
    let mut cmd = Command::new("powershell.exe");
    cmd.env_remove("PSModulePath")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
        ])
        .arg(crate::ps_exec::encoded_command(&script))
        .stdout(Stdio::piped())
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    let mut guard = crate::engine::ProcessGuard::spawn(cmd).map_err(|_| Failure::Connection)?;
    let out = guard.child_mut().stdout.take().ok_or(Failure::Invalid)?;
    let read = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        out.take((LIMIT + 64) as u64).read_to_end(&mut bytes).ok()?;
        (bytes.len() < LIMIT + 64).then_some(bytes)
    });
    let result = guard.wait_or_cancel(&AtomicBool::new(false), Some(Duration::from_secs(12)));
    drop(guard);
    let output = read
        .join()
        .ok()
        .flatten()
        .and_then(|bytes| String::from_utf8(bytes).ok());
    match result {
        Ok(status) if status.success() => envelope(output.as_deref().ok_or(Failure::Invalid)?),
        Err(crate::engine::WaitEnd::TimedOut) => Err(Failure::Timeout),
        _ => Err(Failure::Connection),
    }
}

pub fn fetch() -> Release {
    crate::lifecycle::measure(
        crate::lifecycle::Log::Startup,
        "github-release-check",
        fetch_release,
    )
}

fn fetch_release() -> Release {
    match request(API) {
        Ok(Reply::Body(body)) => parse_latest(&body, installed()),
        Ok(Reply::Missing) => match request(LIST) {
            Ok(Reply::Body(body)) => parse_listing(&body, installed()),
            Ok(Reply::Missing) => Release::Error(Failure::Http(404)),
            Err(error) => Release::Error(error),
        },
        Err(error) => Release::Error(error),
    }
}

#[cfg(test)]
pub(crate) fn fixture() -> Release {
    // Releases use numeric tags even when the local preview has a letter suffix.
    let tag = format!("v{}", crate::APP_VERSION.trim_end_matches('a'));
    parse_latest(
        &format!(
            r#"{{"draft":false,"prerelease":false,"tag_name":"{tag}","published_at":"2026-11-19T14:00:00Z","body":"Offline Blender CPU catalog\nGitHub release download","html_url":"{RELEASES_PAGE}/tag/{tag}","assets":[{{"name":"WinDiag.exe","state":"uploaded","browser_download_url":"{RELEASES_PAGE}/download/{tag}/WinDiag.exe"}}]}}"#
        ),
        crate::APP_VERSION,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(tag: &str, file: &str) -> String {
        format!(
            r##"{{"draft":false,"prerelease":false,"tag_name":"{tag}","published_at":"2026-11-19T14:00:00Z","body":"# Update\n- CPU catalogue","html_url":"{RELEASES_PAGE}/tag/{tag}","assets":[{{"name":"{file}","state":"uploaded","browser_download_url":"{RELEASES_PAGE}/download/{tag}/{file}"}}]}}"##
        )
    }

    #[test]
    fn numeric_versions_and_verified_download() {
        for (running, relation) in [
            ("1.9", Relation::Update),
            ("1.10", Relation::Update),
            ("1.14", Relation::Current),
            ("1.15", Relation::Ahead),
        ] {
            let Release::Stable(info) = parse_latest(&record("v1.14", "WinDiag.exe"), running)
            else {
                panic!()
            };
            assert_eq!(info.relation, relation);
            assert!(info.download.is_some());
            assert_eq!(info.published, "2026-11-19");
            assert_eq!(info.notes, "Update\nCPU catalogue");
        }
        let Release::Stable(info) = parse_listing(
            &format!(
                "[{},{}]",
                record("v1.9", "WinDiag.exe"),
                record("v1.10", "WinDiag.exe")
            ),
            "1.9",
        ) else {
            panic!()
        };
        assert_eq!(info.tag, "v1.10");
        assert_eq!(info.relation, Relation::Update);
    }

    #[test]
    fn private_stale_and_untrusted_records_have_no_download() {
        let ready = record("v1.14", "WinDiag.exe");
        let draft = ready.replace(r#""draft":false"#, r#""draft":true"#);
        let beta = ready.replace(r#""prerelease":false"#, r#""prerelease":true"#);
        assert_eq!(
            parse_listing(&format!("[{draft},{beta}]"), "1.14"),
            Release::NoStable
        );
        assert_eq!(parse_listing("[]", "1.14"), Release::NoPublished);
        assert_eq!(
            parse_latest(&draft, "1.14"),
            Release::Error(Failure::Invalid)
        );
        let bad_asset = ready.replace("/download/v1.14/WinDiag.exe", "/download/v1.13/WinDiag.exe");
        for input in [record("v0.4.3", "WinStateDiag.exe"), bad_asset] {
            let Release::Stable(info) = parse_latest(&input, "1.14") else {
                panic!()
            };
            assert!(info.download.is_none());
        }
        assert_eq!(
            parse_latest(
                &ready.replace("github.com/AlexHDman", "example.com/AlexHDman"),
                "1.14"
            ),
            Release::Error(Failure::Invalid)
        );
        assert_eq!(parse_latest("{}", "1.14"), Release::Error(Failure::Invalid));
    }

    #[test]
    fn offline_timeout_rate_limit_and_no_release_have_distinct_localized_states() {
        for (message, failure) in [
            ("WSD_NETWORK", Failure::Connection),
            ("WSD_TIMEOUT", Failure::Timeout),
            ("WSD_RATE", Failure::RateLimit),
            ("WSD_HTTP 429", Failure::RateLimit),
            ("WSD_HTTP 403", Failure::Http(403)),
        ] {
            assert_eq!(envelope(&format!("{message}\r\n")).err(), Some(failure));
            for ru in [false, true] {
                assert_ne!(
                    Release::Error(failure).text(ru),
                    Release::NoPublished.text(ru)
                );
                assert_ne!(
                    Release::Error(failure).text(ru),
                    Release::Unchecked.text(ru)
                );
            }
        }
        assert!(matches!(envelope("WSD_HTTP 404\n"), Ok(Reply::Missing)));
        assert_eq!(installed(), crate::APP_VERSION);
    }

    #[test]
    #[ignore = "Opt-in public GitHub HTTPS request"]
    fn github_public_release_read() {
        let status = fetch();
        println!("Installed {} · public result {status:?}", installed());
        let Release::Stable(info) = status else {
            panic!("Expected a stable public release");
        };
        if let Ok(tag) = std::env::var("WSD_EXPECT_LATEST") {
            assert_eq!(info.tag, tag);
            if tag == format!("v{}", crate::APP_VERSION) {
                assert_eq!(info.relation, Relation::Current);
                assert!(info.download.is_some());
            }
        }
    }
}
