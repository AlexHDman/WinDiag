//! C8 launches explicitly configured external tools from the portable sibling folder.
use crate::deep_checks::json::{self, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};

#[derive(Clone, Copy)]
pub(crate) struct Tool {
    pub id: &'static str,
    pub name: &'static str,
    pub relative: &'static str,
    icon: &'static [u8],
}

const ICON_EDGE: usize = 48;

impl Tool {
    pub fn image(self) -> Option<egui::ColorImage> {
        (!self.icon.is_empty())
            .then(|| egui::ColorImage::from_rgba_premultiplied([ICON_EDGE, ICON_EDGE], self.icon))
    }

    pub fn is_diagnostic_package(self) -> bool {
        self.id == "microsoft_fix"
    }

    pub fn is_disk_diagnostic(self) -> bool {
        matches!(self.id, "crystaldiskinfo" | "victoria")
    }

    // Existing entries remain relative to =CLEAN=. The two new entries
    // are relative to the executable's folder, including moves out of =CLEAN=.
    fn settings_base(self, kit: &Path) -> &Path {
        if self.is_disk_diagnostic() {
            kit.parent().unwrap_or(kit)
        } else {
            kit
        }
    }

    pub fn accepts_path(self, path: &Path) -> bool {
        if !valid_path(path) {
            return false;
        }
        let ext = path.extension().unwrap_or_default();
        if self.is_diagnostic_package() {
            ext.eq_ignore_ascii_case("diagcab")
        } else if self.is_disk_diagnostic() || self.id == AIDA64.id {
            ext.eq_ignore_ascii_case("exe")
        } else {
            !ext.eq_ignore_ascii_case("diagcab")
        }
    }
}

pub(crate) const CRYSTALDISKINFO: Tool = Tool {
    id: "crystaldiskinfo",
    name: "CrystalDiskInfo",
    relative: "CrystalDiskInfo/DiskInfo64.exe",
    icon: include_bytes!("../assets/c8/crystaldiskinfo.rgba"),
};
pub(crate) const VICTORIA: Tool = Tool {
    id: "victoria",
    name: "Victoria",
    relative: "Victoria/Victoria.exe",
    icon: include_bytes!("../assets/c8/victoria.rgba"),
};

pub(crate) const AIDA64: Tool = Tool {
    id: "aida64",
    name: "AIDA64",
    relative: "AIDA64/aida64.exe",
    icon: include_bytes!("../assets/c8/aida64.rgba"),
};

pub(crate) const TOOLS: [Tool; 18] = [
    AIDA64,
    Tool {
        id: "lhm",
        name: "LibreHardwareMonitor",
        relative: "LibreHardwareMonitor/LibreHardwareMonitor.exe",
        icon: include_bytes!("../assets/c8/lhm.rgba"),
    },
    Tool {
        id: "diskscanner",
        name: "Macrorit Disk Scanner",
        relative: "Macrofit DiskScanner/x64/dm.st.exe",
        icon: include_bytes!("../assets/c8/diskscanner.rgba"),
    },
    Tool {
        id: "defrag",
        name: "Auslogics Disk Defrag",
        relative: "Auslogics Disk Defrag/AuslogicsDiskDefragPortable.exe",
        icon: include_bytes!("../assets/c8/defrag.rgba"),
    },
    Tool {
        id: "ssdoptimizer",
        name: "Auslogics SSD Optimizer",
        relative: "Auslogics SSDOptimizer/AuslogicsSSDOptimizerPortable.exe",
        icon: include_bytes!("../assets/c8/ssdoptimizer.rgba"),
    },
    CRYSTALDISKINFO,
    VICTORIA,
    Tool {
        id: "bleachbit",
        name: "BleachBit",
        relative: "BleachBit/bleachbit.exe",
        icon: include_bytes!("../assets/c8/bleachbit.rgba"),
    },
    Tool {
        id: "cleanmgrplus",
        name: "cleanmgrplus",
        relative: "cleanmgrplus/Cleanmgr+.exe",
        icon: include_bytes!("../assets/c8/cleanmgrplus.rgba"),
    },
    Tool {
        id: "regorganizer",
        name: "Reg Organizer",
        relative: "Reg Organizer/RegOrganizerPortable.exe",
        icon: include_bytes!("../assets/c8/regorganizer.rgba"),
    },
    Tool {
        id: "dismpp",
        name: "Dism++",
        relative: "Dism++/Dism++x64.exe",
        icon: include_bytes!("../assets/c8/dismpp.rgba"),
    },
    Tool {
        id: "win11debloat",
        name: "Win11Debloat",
        relative: "Win11Debloat/Run.bat",
        icon: include_bytes!("../assets/c8/win11debloat.rgba"),
    },
    Tool {
        id: "wrt",
        name: "Windows Repair Toolbox",
        relative: "WindowsRepairToolbox/Windows_Repair_Toolbox.exe",
        icon: include_bytes!("../assets/c8/wrt.rgba"),
    },
    Tool {
        id: "optimizer",
        name: "Optimizer",
        relative: "Optimizer.exe",
        icon: include_bytes!("../assets/c8/optimizer.rgba"),
    },
    Tool {
        id: "multron",
        name: "MultronWinCleaner",
        relative: "MultronWinCleaner/MultronWinCleaner.exe",
        icon: include_bytes!("../assets/c8/multron.rgba"),
    },
    Tool {
        id: "minersearch",
        name: "MinerSearch",
        relative: "MinerSearch/MinerSearch_v1.5.0.0.exe",
        icon: include_bytes!("../assets/c8/minersearch.rgba"),
    },
    Tool {
        id: "expcdelete",
        name: "EXPC Uninstaller",
        relative: "EXPCdelete.exe",
        icon: include_bytes!("../assets/c8/expcdelete.rgba"),
    },
    Tool {
        id: "microsoft_fix",
        name: "Microsoft Program Install and Uninstall",
        relative: "MicrosoftProgram_Install_and_Uninstall.meta.diagcab",
        icon: &[],
    },
];

pub(crate) const MICROSOFT_TOOL: Tool = TOOLS[17];

const KIT_NAME: &str = "=CLEAN=";

pub(crate) fn root(exe_dir: &Path) -> PathBuf {
    exe_dir.join(KIT_NAME)
}

const MAX_SETTINGS: usize = 64 * 1024;

#[derive(Default)]
pub(crate) struct Settings(BTreeMap<String, PathBuf>);

impl Settings {
    pub fn load(root: &Path) -> std::io::Result<Self> {
        crate::lifecycle::measure(
            crate::lifecycle::Log::Startup,
            "portable-tools-settings",
            || Self::read_settings(root),
        )
    }

    fn read_settings(root: &Path) -> std::io::Result<Self> {
        let Some(text) = read_config(&root.join("tools.json"))? else {
            return Ok(Self::default());
        };
        let Some(Value::Obj(fields)) = json::parse(text.trim_start_matches('\u{feff}')) else {
            return Err(invalid("Invalid tools.json"));
        };
        let mut map = BTreeMap::new();
        for (key, value) in fields {
            let path = PathBuf::from(
                value
                    .as_str()
                    .ok_or_else(|| invalid("Expected tool path"))?,
            );
            if !valid_path(&path) || map.insert(key, path).is_some() {
                return Err(invalid("Invalid or repeated tool path"));
            }
        }
        Ok(Self(map))
    }

    pub fn path(&self, root: &Path, tool: Tool) -> PathBuf {
        match self.0.get(tool.id) {
            Some(path) => {
                if tool.is_disk_diagnostic()
                    && let Ok(inside) = path.strip_prefix(KIT_NAME)
                {
                    return root.join(inside);
                }
                tool.settings_base(root).join(path)
            }
            None => root.join(Path::new(tool.relative).components().collect::<PathBuf>()),
        }
    }

    pub fn is_portable(&self, tool: Tool) -> bool {
        self.0.get(tool.id).is_none_or(|path| path.is_relative())
    }
}

fn read_config(path: &Path) -> std::io::Result<Option<String>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !meta.is_file() || meta.is_symlink() || meta.len() > MAX_SETTINGS as u64 {
        return Err(invalid("Invalid C8 configuration"));
    }
    let mut text = String::new();
    fs::File::open(path)?
        .take((MAX_SETTINGS + 1) as u64)
        .read_to_string(&mut text)?;
    if text.len() > MAX_SETTINGS {
        return Err(invalid("C8 configuration exceeds size limit"));
    }
    Ok(Some(text))
}

fn write_config(folder: &Path, name: &str, data: &str) -> std::io::Result<()> {
    if data.len() > MAX_SETTINGS {
        return Err(invalid("C8 configuration exceeds size limit"));
    }
    fs::create_dir_all(folder)?;
    let temp = folder.join(format!(".tools-{}.tmp", crate::repair::operation_id()));
    let mut output = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temp)?;
    let result = output
        .write_all(data.as_bytes())
        .and_then(|()| output.sync_all());
    drop(output);
    let result = result
        .and_then(|()| crate::report_package::rename_archive(&temp, &folder.join(name), true));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

const ROOT_CONFIG: &str = "tools-root.json";

pub(crate) fn selected_root(install: &Path, preferences: &Path) -> std::io::Result<PathBuf> {
    let default = root(install);
    let Some(text) = read_config(&preferences.join(ROOT_CONFIG))? else {
        return Ok(default);
    };
    let saved = json::parse(text.trim_start_matches('\u{feff}'))
        .and_then(|v| v.as_str().map(PathBuf::from))
        .filter(|p| {
            !p.as_os_str().is_empty()
                && !p.as_os_str().to_string_lossy().contains('\0')
                && (p.is_absolute() || relative_path(p))
        })
        .ok_or_else(|| invalid("Invalid C8 folder preference"))?;
    let chosen = install.join(saved);
    if !chosen.is_dir() && default.is_dir() {
        return Ok(default);
    }
    Ok(chosen)
}

pub(crate) fn select_root(
    install: &Path,
    preferences: &Path,
    picked: &Path,
) -> std::io::Result<(PathBuf, Settings)> {
    if !picked.is_absolute() || !picked.is_dir() {
        return Err(invalid("Choose an available tool folder"));
    }
    // The parent of a normal kit is also a useful target for the folder picker.
    let nested = root(picked);
    let kit = if nested.is_dir()
        && !TOOLS
            .iter()
            .any(|tool| picked.join(tool.relative).is_file())
    {
        nested
    } else {
        picked.to_path_buf()
    };
    let config = Settings::load(&kit)?;
    let canonical = kit.canonicalize()?;
    let home = install.canonicalize()?;
    let stored = canonical.strip_prefix(&home).unwrap_or(&kit);
    let stored = if stored.as_os_str().is_empty() {
        Path::new(".")
    } else {
        stored
    };
    let stored = stored
        .to_str()
        .ok_or_else(|| invalid("Path is not representable in UTF-8"))?;
    write_config(preferences, ROOT_CONFIG, &json::string(stored))?;
    Ok((kit, config))
}

fn invalid(message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message)
}

fn valid_path(path: &Path) -> bool {
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    let binary = ext.eq_ignore_ascii_case("exe");
    let script = ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat");
    if !binary && !script && !ext.eq_ignore_ascii_case("diagcab") {
        return false;
    }
    let text = path.to_string_lossy();
    if text.contains('\0') || (script && text.contains(['%', '!', '"', '\n', '\r'])) {
        return false;
    }
    (path.is_absolute() || relative_path(path))
        && !path.components().any(|c| c == Component::ParentDir)
}

fn relative_path(path: &Path) -> bool {
    path.components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

pub(crate) fn save(root: &Path, tool: Tool, picked: &Path) -> std::io::Result<Settings> {
    let selection_error = || {
        invalid(if tool.is_diagnostic_package() {
            "Choose an existing DIAGCAB"
        } else if tool.is_disk_diagnostic() {
            "Choose an existing EXE"
        } else {
            "Choose an existing EXE, BAT or CMD"
        })
    };
    if !tool.accepts_path(picked) {
        return Err(selection_error());
    }
    let base = tool.settings_base(root);
    let target = base.join(picked);
    if !tool.accepts_path(&target) || !target.is_file() {
        return Err(selection_error());
    }
    fs::create_dir_all(root)?;
    let absolute = target.canonicalize()?;
    let home = base.canonicalize()?;
    let stored = if tool.is_disk_diagnostic()
        && let Ok(inside) = absolute.strip_prefix(root.canonicalize()?)
    {
        // Keep old =CLEAN= records readable, including after renaming the kit.
        Path::new(KIT_NAME).join(inside)
    } else {
        match absolute.strip_prefix(&home) {
            // =CLEAN= in a disk-tool preference denotes the selected kit.
            Ok(relative) if !tool.is_disk_diagnostic() || !relative.starts_with(KIT_NAME) => {
                relative.to_path_buf()
            }
            _ => target,
        }
    };
    let mut settings = Settings::load(root)?;
    settings.0.insert(tool.id.into(), stored);
    let data = settings
        .0
        .iter()
        .map(|(id, path)| {
            let s = path
                .to_str()
                .ok_or_else(|| invalid("Path is not representable in UTF-8"))?;
            Ok(format!("  {}: {}", json::string(id), json::string(s)))
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    let data = format!("{{\n{}\n}}\n", data.join(",\n"));
    write_config(root, "tools.json", &data)?;
    Ok(settings)
}

pub(crate) fn launch_with(
    tool: Tool,
    path: &Path,
    start: impl FnOnce(&Path, &Path) -> Result<(), String>,
) -> Result<(), String> {
    if !path.is_absolute() || !tool.accepts_path(path) || !path.is_file() {
        return Err("Файл не найден или тип запуска не поддерживается".into());
    }
    let directory = path.parent().ok_or("Рабочая папка недоступна")?;
    start(path, directory)
}

fn launch_checked(
    tool: Tool,
    path: &Path,
    handler_available: impl FnOnce() -> bool,
    start: impl FnOnce(&Path, &Path) -> Result<(), String>,
) -> Result<(), String> {
    launch_with(tool, path, |file, dir| {
        if tool.is_diagnostic_package() && !handler_available() {
            return Err("Windows не зарегистрировала доступный обработчик .diagcab".into());
        }
        start(file, dir)
    })
}

#[cfg(windows)]
pub(crate) fn diagcab_handler() -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;

    #[link(name = "shlwapi")]
    unsafe extern "system" {
        fn AssocQueryStringW(
            flags: u32,
            item: u32,
            association: *const u16,
            verb: *const u16,
            output: *mut u16,
            count: *mut u32,
        ) -> i32;
    }
    let association: Vec<_> = ".diagcab\0".encode_utf16().collect();
    let verb: Vec<_> = "open\0".encode_utf16().collect();
    let mut result = vec![0u16; 32_768];
    let mut len = result.len() as u32;
    // ASSOCSTR_EXECUTABLE is 2. Do not fall back to a generic file handler.
    let hr = unsafe {
        AssocQueryStringW(
            0,
            2,
            association.as_ptr(),
            verb.as_ptr(),
            result.as_mut_ptr(),
            &mut len,
        )
    };
    if hr != 0 {
        return None;
    }
    let end = result.iter().position(|c| *c == 0)?;
    let path = PathBuf::from(std::ffi::OsString::from_wide(&result[..end]));
    (path.is_absolute() && path.is_file()).then_some(path)
}

#[cfg(not(windows))]
pub(crate) fn diagcab_handler() -> Option<PathBuf> {
    None
}

pub(crate) fn launch(tool: Tool, path: &Path) -> Result<(), String> {
    launch_checked(
        tool,
        path,
        || diagcab_handler().is_some(),
        |file, dir| crate::engine::shell_open_in(file, Some(dir)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kit(label: &str) -> PathBuf {
        std::env::temp_dir()
            .join(format!(
                "WinDiag C8 {label} {}",
                crate::repair::operation_id()
            ))
            .join("=CLEAN=")
    }

    fn place(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"test only; never executed").unwrap();
    }

    #[test]
    fn all_approved_tools_route_only_to_explicit_target_and_working_directory() {
        let root = kit("13");
        let settings = Settings::default();
        let mut verified = std::collections::HashSet::new();
        assert_eq!(TOOLS.len(), 18);
        for tool in TOOLS {
            let target = settings.path(&root, tool);
            assert!(verified.insert(tool.id));
            place(&target);
            place(&target.parent().unwrap().join("not-the-launcher.exe"));
            launch_with(tool, &target, |path, dir| {
                assert_eq!(path, root.join(tool.relative));
                assert_eq!(path.parent(), Some(dir));
                Ok(())
            })
            .unwrap();
        }
        assert!(
            launch_with(TOOLS[0], &root.join("missing.exe"), |_, _| panic!(
                "missing file must not launch"
            ))
            .is_err()
        );
    }

    #[test]
    fn saved_renamed_tool_survives_restart_and_new_kit_location() {
        let original = kit("оригинал");
        let target = original.join(TOOLS[0].relative);
        place(&target);
        let renamed = target.with_file_name("Новое имя инструмента.exe");
        fs::rename(&target, &renamed).unwrap();
        save(&original, TOOLS[0], &renamed).unwrap();
        let config = fs::read(original.join("tools.json")).unwrap();
        let settings = Settings::load(&original).unwrap();
        assert_eq!(settings.path(&original, TOOLS[0]), renamed);
        let relocated = kit("папка с пробелами");
        let relocated_tool = relocated.join(renamed.strip_prefix(&original).unwrap());
        place(&relocated_tool);
        fs::write(relocated.join("tools.json"), config).unwrap();
        let reloaded = Settings::load(&relocated).unwrap();
        assert_eq!(reloaded.path(&relocated, TOOLS[0]), relocated_tool);
        assert!(
            launch_with(TOOLS[0], &relocated_tool, |path, dir| {
                assert_eq!(path, relocated_tool);
                assert_eq!(dir, relocated_tool.parent().unwrap());
                Err("synthetic launch failed".into())
            })
            .unwrap_err()
            .contains("synthetic")
        );
    }

    #[test]
    fn disk_tool_paths_stay_relative_to_windiag_after_rename_and_move() {
        let original = kit("исходный комплект");
        let home = original.parent().unwrap();
        let entries = [
            (CRYSTALDISKINFO, Path::new("Утилиты/DiskInfo новое имя.exe")),
            (VICTORIA, Path::new("=CLEAN=/Victoria/Диагностика.exe")),
        ];

        let legacy_override = original.join("AIDA64/Старый путь.exe");
        place(&legacy_override);
        save(&original, TOOLS[0], &legacy_override).unwrap();
        for (tool, relative) in entries {
            let target = Settings::default().path(&original, tool);
            place(&target);
            let renamed = home.join(relative);
            fs::create_dir_all(renamed.parent().unwrap()).unwrap();
            fs::rename(target, &renamed).unwrap();
            assert!(save(&original, tool, &renamed).unwrap().is_portable(tool));
        }
        let config = fs::read(original.join("tools.json")).unwrap();
        let parsed = json::parse(std::str::from_utf8(&config).unwrap()).unwrap();
        for (tool, relative) in entries {
            assert_eq!(
                Path::new(parsed.get(tool.id).unwrap().as_str().unwrap()),
                relative
            );
        }
        assert_eq!(
            Path::new(parsed.get(TOOLS[0].id).unwrap().as_str().unwrap()),
            Path::new("AIDA64/Старый путь.exe")
        );

        let relocated = kit("перенос на другой компьютер");
        for (_, relative) in entries {
            place(&relocated.parent().unwrap().join(relative));
        }
        place(&relocated.join("AIDA64/Старый путь.exe"));
        fs::write(relocated.join("tools.json"), config).unwrap();
        let previous = Settings::load(&relocated).unwrap();
        assert_eq!(
            previous.path(&relocated, TOOLS[0]),
            relocated.join("AIDA64/Старый путь.exe")
        );
        for (tool, relative) in entries {
            let target = previous.path(&relocated, tool);
            assert_eq!(target, relocated.parent().unwrap().join(relative));
            launch_with(tool, &target, |path, work_dir| {
                assert_eq!(path, target);
                assert_eq!(Some(work_dir), target.parent());
                Ok(())
            })
            .unwrap();
        }

        let batch = relocated.join("no-automatic-test.bat");
        place(&batch);
        assert!(save(&relocated, VICTORIA, &batch).is_err());
        assert!(
            launch_with(VICTORIA, &batch, |_, _| panic!(
                "a batch file is not a Victoria executable"
            ))
            .is_err()
        );
    }

    #[test]
    fn whole_toolkit_is_selected_at_once_and_portable_preference_follows_install() {
        let current = kit("previous drive");
        let install = current.parent().unwrap();
        let preferences = kit("state").parent().unwrap().join("prefs");
        assert_eq!(selected_root(install, &preferences).unwrap(), current);
        let custom = install.join("Portable tools");
        for tool in TOOLS {
            place(&custom.join(tool.relative));
        }
        let renamed = custom.join("Victoria").join("Victoria new.exe");
        fs::rename(custom.join(VICTORIA.relative), &renamed).unwrap();
        save(&custom, VICTORIA, &renamed).unwrap();
        let (chosen, settings) = select_root(install, &preferences, &custom).unwrap();
        assert_eq!(chosen, custom);
        assert_eq!(settings.path(&chosen, VICTORIA), renamed);
        assert_eq!(selected_root(install, &preferences).unwrap(), custom);
        let stored = fs::read_to_string(preferences.join(ROOT_CONFIG)).unwrap();
        assert_eq!(
            json::parse(&stored).unwrap().as_str(),
            Some("Portable tools")
        );

        let other = kit("new drive");
        let relocated = other.parent().unwrap();
        let dest = relocated.join("Portable tools");
        for tool in TOOLS {
            place(&dest.join(tool.relative));
        }
        let new_victoria = dest.join("Victoria").join("Victoria new.exe");
        fs::rename(dest.join(VICTORIA.relative), &new_victoria).unwrap();
        fs::copy(custom.join("tools.json"), dest.join("tools.json")).unwrap();
        assert_eq!(selected_root(relocated, &preferences).unwrap(), dest);
        assert_eq!(
            Settings::load(&dest).unwrap().path(&dest, VICTORIA),
            new_victoria
        );
        let renamed_kit = relocated.join("Different kit name");
        fs::rename(&dest, &renamed_kit).unwrap();
        let (_, settings) = select_root(relocated, &preferences, &renamed_kit).unwrap();
        assert_eq!(
            settings.path(&renamed_kit, VICTORIA),
            renamed_kit.join("Victoria/Victoria new.exe")
        );
        let parent_choice = kit("nested kit");
        place(&parent_choice.join(CRYSTALDISKINFO.relative));
        assert_eq!(
            select_root(install, &preferences, parent_choice.parent().unwrap())
                .unwrap()
                .0,
            parent_choice
        );
    }

    #[test]
    fn all_embedded_logos_have_color_and_are_distinct() {
        let mut unique = std::collections::HashSet::new();
        for tool in TOOLS {
            assert!(unique.insert(tool.icon));
            let Some(image) = tool.image() else {
                assert!(tool.is_diagnostic_package());
                continue;
            };
            assert_eq!(image.size, [ICON_EDGE, ICON_EDGE]);
            assert!(
                image.pixels.iter().any(|p| {
                    let [r, g, b, a] = p.to_array();
                    a > 40 && r.max(g).max(b) - r.min(g).min(b) > 16
                }),
                "{}",
                tool.name
            );
        }
    }

    #[test]
    fn malformed_config_and_read_only_target_report_error_without_replacement() {
        let root = kit("errors");
        let target = root.join(TOOLS[0].relative);
        place(&target);
        let config = root.join("tools.json");
        fs::write(&config, b"{broken").unwrap();
        assert!(save(&root, TOOLS[0], &target).is_err());
        assert_eq!(fs::read(&config).unwrap(), b"{broken");
        #[cfg(windows)]
        {
            fs::write(&config, b"{}").unwrap();
            let mut permissions = fs::metadata(&config).unwrap().permissions();
            permissions.set_readonly(true);
            fs::set_permissions(&config, permissions).unwrap();
            assert!(save(&root, TOOLS[0], &target).is_err());
            assert_eq!(fs::read(config).unwrap(), b"{}");
        }
        assert!(!valid_path(Path::new("../unapproved.cmd")));
        assert!(!valid_path(Path::new("some%variable%.bat")));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "read-only inventory of the supplied local external utilities"]
    fn local_tool_entrypoints_and_resource_icons() {
        let root = PathBuf::from(std::env::var_os("WSD_C8_KIT").unwrap());
        let settings = Settings::default();
        for tool in TOOLS {
            let target = settings.path(&root, tool);
            let image = tool.image();
            assert!(
                image
                    .as_ref()
                    .is_some_and(|i| i.pixels.iter().any(|c| c.a() > 0))
                    || tool.is_diagnostic_package()
            );
            let checked = launch_with(tool, &target, |path, principal| {
                assert_eq!(path, target);
                assert_eq!(path.parent(), Some(principal));
                Ok(())
            });
            assert!(checked.is_ok(), "{target:?}");
            println!(
                "{} | {} | icon={} | mock=PASS",
                tool.name,
                tool.relative,
                if image.is_some() { "48x48" } else { "vector" }
            );
        }
        println!(
            "Windows DIAGCAB associated: {}",
            diagcab_handler().is_some()
        );
    }

    #[test]
    fn diagnostic_package_requires_handler_and_preserves_its_portable_path() {
        let root = kit("diagcab");
        let tool = TOOLS
            .into_iter()
            .find(|t| t.is_diagnostic_package())
            .unwrap();
        let picked = root.join("Fix Copy.diagcab");
        place(&picked);
        save(&root, tool, &picked).unwrap();
        let settings = Settings::load(&root).unwrap();
        assert!(settings.is_portable(tool));
        assert_eq!(settings.path(&root, tool), picked);
        assert!(!tool.accepts_path(&picked.with_extension("exe")));
        assert!(!AIDA64.accepts_path(&picked));
        let fail = launch_checked(
            tool,
            &picked,
            || false,
            |_, _| panic!("No association must block launch"),
        );
        assert!(fail.unwrap_err().contains(".diagcab"));
        launch_checked(
            tool,
            &picked,
            || true,
            |file, dir| {
                assert_eq!(file, picked);
                assert_eq!(dir, root);
                Ok(())
            },
        )
        .unwrap();
    }
}
