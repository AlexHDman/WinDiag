use super::{
    files::{self, Access, Job},
    rules::{Operation, Rule, Scope, valid_segment},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File},
    io::Read,
    os::windows::{ffi::OsStringExt, fs::MetadataExt},
    path::{Path, PathBuf},
    time::Duration,
};
use windows_sys::{
    Win32::{
        Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT,
        System::SystemInformation::GetWindowsDirectoryW,
        UI::Shell::{
            FOLDERID_LocalAppData, FOLDERID_Profile, FOLDERID_ProgramData, FOLDERID_RoamingAppData,
            SHGetKnownFolderPath,
        },
    },
    core::GUID,
};

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemFree(pointer: *mut std::ffi::c_void);
}

fn known(id: &GUID) -> Option<PathBuf> {
    let mut path = std::ptr::null_mut();
    let result = unsafe { SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut path) };
    if result < 0 || path.is_null() {
        return None;
    }
    let length = (0..32768).find(|i| unsafe { *path.add(*i) == 0 });
    let result = length.map(|n| {
        let slice = unsafe { std::slice::from_raw_parts(path, n) };
        PathBuf::from(OsString::from_wide(slice))
    });
    unsafe { CoTaskMemFree(path.cast()) };
    result
}

pub fn windows() -> Option<PathBuf> {
    let mut buffer = vec![0u16; 32768];
    let len = unsafe { GetWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    (len > 0 && len < buffer.len()).then(|| PathBuf::from(OsString::from_wide(&buffer[..len])))
}

pub(crate) fn active_local_appdata() -> Option<PathBuf> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::HANDLE,
        Security::{EqualSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser},
        System::Threading::{
            GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        },
        UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId},
    };
    let token = |process: HANDLE| {
        let mut token = std::ptr::null_mut();
        let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
        (ok != 0).then(|| unsafe { OwnedHandle::from_raw_handle(token) })
    };
    let shell = unsafe { GetShellWindow() };
    if shell.is_null() {
        return None;
    }
    let mut pid = 0;
    if unsafe { GetWindowThreadProcessId(shell, &mut pid) } == 0 || pid == 0 {
        return None;
    }
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return None;
    }
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let shell_token = token(process.as_raw_handle())?;
    let self_token = token(unsafe { GetCurrentProcess() })?;
    let read_user = |token: &OwnedHandle, buffer: &mut [usize; 32]| {
        let mut length = 0;
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                buffer.as_mut_ptr().cast(),
                std::mem::size_of_val(buffer) as u32,
                &mut length,
            )
        };
        (ok != 0).then(|| unsafe { (&*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid })
    };
    let mut a = [0; 32];
    let mut b = [0; 32];
    if unsafe {
        EqualSid(
            read_user(&shell_token, &mut a)?,
            read_user(&self_token, &mut b)?,
        )
    } == 0
    {
        return None;
    }
    known(&FOLDERID_LocalAppData)
}

fn no_reparse(path: &Path) -> bool {
    files::volume(path).is_some()
        && path.ancestors().all(|dir| {
            fs::symlink_metadata(dir)
                .is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
        })
}

#[derive(Clone, Debug)]
pub struct Profile {
    pub name: String,
    pub root: PathBuf,
    local: PathBuf,
    roaming: PathBuf,
    pub current: bool,
}

#[derive(Clone)]
pub struct Host {
    pub profiles: Vec<Profile>,
    pub browsers: Vec<BTreeMap<String, Vec<String>>>,
    pub volumes: Vec<PathBuf>,
    pub free: Vec<Option<u64>>,
    pub recycle: Vec<Option<(u64, u64)>>,
    pub servicing: super::native::Servicing,
    pub windows: Option<PathBuf>,
    pub build: Option<u32>,
    program_data: Option<PathBuf>,
    report_root: PathBuf,
    user_data: PathBuf,
}

impl Host {
    #[cfg(test)]
    pub fn fixture() -> Self {
        Self {
            profiles: vec![Profile {
                name: String::new(),
                root: r"C:\Users\Fixture".into(),
                local: r"C:\Users\Fixture\AppData\Local".into(),
                roaming: r"C:\Users\Fixture\AppData\Roaming".into(),
                current: true,
            }],
            browsers: vec![
                [
                    ("Google Chrome", vec!["Default", "Profile 1"]),
                    ("Microsoft Edge", vec!["Default"]),
                    ("Mozilla Firefox", vec!["fixture.default"]),
                ]
                .into_iter()
                .map(|(name, ids)| (name.into(), ids.into_iter().map(str::to_owned).collect()))
                .collect(),
            ],
            volumes: vec![r"C:\".into()],
            free: vec![Some(37 * 1024 * 1024 * 1024)],
            recycle: vec![Some((1, 4096))],
            servicing: super::native::Servicing::default(),
            windows: Some(r"C:\Windows".into()),
            build: Some(26100),
            program_data: None,
            report_root: PathBuf::new(),
            user_data: PathBuf::new(),
        }
    }
    pub fn current(
        report_root: PathBuf,
        user_data: PathBuf,
        rules: &[Rule],
        current_only: bool,
    ) -> Self {
        let primary = (|| {
            Some(Profile {
                name: String::new(),
                root: known(&FOLDERID_Profile)?,
                local: known(&FOLDERID_LocalAppData)?,
                roaming: known(&FOLDERID_RoamingAppData)?,
                current: true,
            })
        })();
        let mut profiles: Vec<_> = primary.into_iter().collect();
        if !current_only
            && let Some(parent) = profiles
                .first()
                .and_then(|p| p.root.parent())
                .map(Path::to_path_buf)
            && let Ok(entries) = fs::read_dir(parent)
        {
            let current_root = profiles[0].root.clone();
            profiles.extend(entries.filter_map(Result::ok).take(96).filter_map(|entry| {
                let root = entry.path();
                let name = entry.file_name().into_string().ok()?;
                let local = root.join("AppData/Local");
                let roaming = root.join("AppData/Roaming");
                if root == current_root
                    || ["default", "default user", "public", "all users"]
                        .iter()
                        .any(|reserved| name.eq_ignore_ascii_case(reserved))
                    || !no_reparse(&local)
                    || !no_reparse(&roaming)
                {
                    return None;
                }
                Some(Profile {
                    name,
                    root,
                    local,
                    roaming,
                    current: false,
                })
            }));
        }
        let (volumes, free): (Vec<_>, Vec<_>) = crate::space_analysis::volumes()
            .into_iter()
            .filter(|v| files::volume(&v.root).is_some())
            .map(|v| (v.root, v.capacity.map(|(_, free)| free)))
            .unzip();
        let build = crate::access::windows_build();
        let recycle = volumes
            .iter()
            .map(|drive| super::native::recycle(drive))
            .collect();
        let servicing = if current_only {
            super::native::Servicing::default()
        } else {
            super::native::servicing()
        };
        let browsers = profiles
            .iter()
            .map(|profile| detect_browsers(profile, rules))
            .collect();
        Self {
            profiles,
            browsers,
            volumes,
            free,
            recycle,
            servicing,
            windows: windows(),
            build,
            program_data: known(&FOLDERID_ProgramData),
            report_root,
            user_data,
        }
    }

    pub fn smart_roots(&self, rule: &Rule) -> Vec<Job> {
        if !super::smart::rule(rule) {
            return Vec::new();
        }
        let profile = self.profiles.iter().find(|profile| profile.current);
        let protected = [&self.report_root, &self.user_data].map(|path| {
            path.canonicalize()
                .unwrap_or_else(|_| path.to_owned())
                .to_string_lossy()
                .trim_start_matches(r"\\?\")
                .trim_end_matches(['\\', '/'])
                .replace('/', "\\")
                .to_lowercase()
        });
        self.volumes
            .iter()
            .flat_map(|disk| self.roots(rule, profile, disk))
            .filter(|job| {
                let path = job.root.to_string_lossy().replace('/', "\\").to_lowercase();
                protected.iter().all(|root| {
                    root.is_empty()
                        || (path != *root
                            && !path.starts_with(&format!("{root}\\"))
                            && !root.starts_with(&format!("{path}\\")))
                })
            })
            .collect()
    }

    pub fn roots(&self, rule: &Rule, profile: Option<&Profile>, disk: &Path) -> Vec<Job> {
        let mut roots = Vec::new();
        if !self.build.is_some_and(|build| rule.supports(build)) {
            return roots;
        }
        let age = Duration::from_secs(u64::from(rule.min_age_days) * 86400);
        let blockers = rule.scope.blockers(&rule.application);
        if rule.operation == Operation::Diagnostics {
            let mut paths = vec![
                self.report_root.clone(),
                self.user_data.join("History"),
                self.user_data.join("Logs"),
                self.user_data.join("RepairHistory"),
            ];
            if let Some(win) = &self.windows {
                paths.extend(
                    [
                        "Minidump",
                        "MEMORY.DMP",
                        "LiveKernelReports",
                        "Logs/CBS",
                        "Logs/DISM",
                        "System32/winevt/Logs",
                    ]
                    .map(|name| win.join(name)),
                );
            }
            if let Some(p) = profile {
                paths.push(p.local.join("CrashDumps"));
                paths.push(p.local.join("Microsoft/Windows/WER"));
            }
            paths.extend(
                self.program_data
                    .iter()
                    .map(|p| p.join("Microsoft/Windows/WER")),
            );
            for path in paths {
                if files::volume(&path).as_deref() != Some(disk) || !no_reparse(&path) {
                    continue;
                }
                let old = path.starts_with(&self.report_root)
                    || path
                        .file_name()
                        .is_some_and(|x| x == "Minidump" || x == "CrashDumps");
                roots.push(Job {
                    rule: rule.id.clone(),
                    root: path,
                    profile: String::new(),
                    age: if old {
                        Duration::from_secs(7 * 86400)
                    } else {
                        Duration::ZERO
                    },
                    // Current system logs, WER and full/active dump paths
                    // are inventory-only. Older reports and minidumps need
                    // a separate explicit per-object confirmation.
                    access: if old {
                        Access::Diagnostic
                    } else {
                        Access::Preview
                    },
                    blocked_by: &[],
                    exclude: vec![],
                });
            }
            return roots;
        }
        if matches!(
            rule.operation,
            Operation::Components | Operation::Delivery | Operation::Recycle
        ) {
            return roots;
        }
        let found = match rule.scope {
            Scope::Windows => self
                .windows
                .iter()
                .cloned()
                .map(|root| (root, String::new()))
                .collect(),
            Scope::Volume => vec![(disk.to_path_buf(), String::new())],
            Scope::Local => profile
                .map(|p| vec![(p.local.clone(), p.name.clone())])
                .unwrap_or_default(),
            Scope::Roaming => profile
                .map(|p| vec![(p.roaming.clone(), p.name.clone())])
                .unwrap_or_default(),
            Scope::Profile => profile
                .map(|p| vec![(p.root.clone(), p.name.clone())])
                .unwrap_or_default(),
            Scope::Firefox | Scope::FirefoxProfile => profile
                .map(|p| firefox_profiles(p, rule.scope == Scope::Firefox))
                .unwrap_or_default(),
            scope => profile
                .and_then(|p| {
                    scope
                        .chromium()
                        .map(|(base, flat)| chromium_profiles(p, base, flat, rule))
                })
                .unwrap_or_default(),
        };
        for (parent, name) in found {
            let path = parent.join(&rule.relative);
            if files::volume(&path).as_deref() != Some(disk) || !no_reparse(&path) {
                continue;
            }
            roots.push(Job {
                rule: rule.id.clone(),
                root: path,
                profile: name,
                age,
                access: if rule.can_clean() {
                    Access::Cleanup
                } else {
                    Access::Preview
                },
                blocked_by: blockers,
                exclude: rule.exclude.clone(),
            });
        }
        roots
    }
}

fn detect_browsers(profile: &Profile, rules: &[Rule]) -> BTreeMap<String, Vec<String>> {
    let mut result: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for rule in rules
        .iter()
        .filter(|rule| rule.category == "browsers" && rule.operation == Operation::Files)
    {
        if result.contains_key(&rule.application) {
            continue;
        }
        let profiles = match rule.scope {
            Scope::Firefox | Scope::FirefoxProfile => firefox_profiles(profile, true),
            scope => scope.chromium().map_or_else(Vec::new, |(base, flat)| {
                chromium_profiles(profile, base, flat, rule)
            }),
        };
        let mut ids: Vec<_> = profiles.into_iter().map(|(_, profile)| profile).collect();
        ids.sort();
        ids.dedup();
        if !ids.is_empty() {
            result.insert(rule.application.clone(), ids);
        }
    }
    result
}

fn chromium_profiles(
    p: &Profile,
    location: &str,
    flat: bool,
    rule: &Rule,
) -> Vec<(PathBuf, String)> {
    if flat {
        let in_roaming = p.roaming.join(location);
        let in_local = p.local.join(location);
        let preferred = if rule.operation == Operation::Files {
            &in_local
        } else {
            &in_roaming
        };
        let fallback = if preferred == &in_local {
            &in_roaming
        } else {
            &in_local
        };
        return [preferred, fallback]
            .into_iter()
            .filter(|path| no_reparse(path))
            .map(|path| (path.clone(), "Default".to_owned()))
            .collect();
    }
    let base = p.local.join(location);
    if !no_reparse(&base) {
        return vec![];
    }
    let mut discovered = BTreeSet::new();
    if let Some(value) = limited_json(&base.join("Local State"))
        && let Some(cache) = value
            .pointer("/profile/info_cache")
            .and_then(|p| p.as_object())
    {
        discovered.extend(
            cache
                .keys()
                .filter(|name| valid_segment(name))
                .take(64)
                .cloned(),
        );
    }
    if let Ok(entries) = fs::read_dir(&base) {
        for entry in entries.filter_map(Result::ok).take(160) {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name == "Default"
                || name
                    .strip_prefix("Profile ")
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            {
                discovered.insert(name);
            }
        }
    }
    discovered
        .into_iter()
        .take(96)
        .filter_map(|name| {
            let path = base.join(&name);
            no_reparse(&path).then_some((path, name))
        })
        .collect()
}

fn limited_json(path: &Path) -> Option<serde_json::Value> {
    if !no_reparse(path) {
        return None;
    }
    let mut data = Vec::new();
    File::open(path)
        .ok()?
        .take(4 * 1024 * 1024 + 1)
        .read_to_end(&mut data)
        .ok()?;
    (data.len() <= 4 * 1024 * 1024)
        .then(|| serde_json::from_slice(&data).ok())
        .flatten()
}

fn firefox_profiles(profile: &Profile, caches: bool) -> Vec<(PathBuf, String)> {
    let base = if caches {
        &profile.local
    } else {
        &profile.roaming
    }
    .join("Mozilla/Firefox/Profiles");
    if !no_reparse(&base) {
        return vec![];
    }
    fs::read_dir(base)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .take(96)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let path = entry.path();
            (valid_segment(&name) && path.is_dir() && no_reparse(&path)).then_some((path, name))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_browsers_and_destructive_scope() {
        let db = super::super::rules::Database::bundled().unwrap();
        let browsers: BTreeSet<_> = db
            .rules
            .iter()
            .filter(|rule| rule.category == "browsers")
            .map(|rule| rule.application.as_str())
            .collect();
        assert_eq!(browsers.len(), 8);
        assert!(
            db.rules
                .iter()
                .filter(|rule| rule.category == "browsers" && rule.can_clean())
                .all(
                    |rule| !["history", "sites", "cookies", "sessions", "downloads"]
                        .iter()
                        .any(|suffix| rule.id.ends_with(suffix))
                )
        );
    }
}
