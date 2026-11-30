//! Descriptive CPU data and one comparable Blender series, embedded in the executable.
use powerlab_core::json::Json;
use regex::Regex;
use std::{collections::BTreeMap, sync::OnceLock};

pub const CATALOG_BYTES: &str = include_str!("../assets/cpu/catalog.json");
pub const TECHAPI: &str = "https://github.com/GetTechAPI/TechAPI";
pub const BLENDER: &str = "https://opendata.blender.org/download/";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Vendor {
    #[default]
    All,
    Intel,
    Amd,
}

#[derive(Clone, Copy, Debug)]
pub struct Score {
    pub mean: f64,
    pub accepted: u32,
    pub excluded: u32,
    pub duplicates: u32,
}

impl Score {
    pub fn few(self) -> bool {
        self.accepted < 5
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecStatus {
    Confirmed,
    Absent,
    NotApplicable,
    Unknown,
}

#[derive(Debug)]
pub struct Spec {
    pub status: SpecStatus,
    pub value: String,
    pub note: String,
}

#[derive(Debug)]
pub struct Specs {
    pub generation: Spec,
    pub socket: Spec,
    pub cores: Spec,
    pub threads: Spec,
    pub p_cores: Spec,
    pub e_cores: Spec,
    pub base_clock: Spec,
    pub boost_clock: Spec,
    pub l2: Spec,
    pub l3: Spec,
    pub graphics: Spec,
    pub memory_type: Spec,
    pub memory_speed: Spec,
    pub pbp: Spec,
    pub mtp: Spec,
    pub tdp: Spec,
    pub ppt: Spec,
}

#[derive(Debug)]
pub struct Cpu {
    pub name: String,
    pub vendor: Vendor,
    pub specs: Specs,
    pub product_url: Option<String>,
    pub score: Option<Score>,
}

pub struct Benchmark {
    pub version: String,
    pub snapshot: String,
}

pub struct Catalog {
    models: Vec<Cpu>,
    by_key: BTreeMap<String, usize>,
    pub ranked: Vec<usize>,
    pub benchmark: Benchmark,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct DetectedCpu<'a> {
    pub name: &'a str,
    pub topology: Option<(u32, u32)>,
}

impl<'a> DetectedCpu<'a> {
    pub fn from_passport(raw: &'a str) -> Self {
        let raw = raw.trim();
        // A1 appends the WMI core/thread counts to the display label.
        if let Some((name, suffix)) = raw.rsplit_once(" · ")
            && let Some((cores, threads)) =
                suffix.strip_suffix('T').and_then(|s| s.split_once("C/"))
            && let (Ok(cores), Ok(threads)) = (cores.parse::<u32>(), threads.parse::<u32>())
            && cores > 0
        {
            return Self {
                name,
                topology: Some((cores, threads)),
            };
        }
        Self {
            name: raw,
            topology: None,
        }
    }
}

pub fn model_key(raw: &str) -> String {
    static GENERATION: OnceLock<Regex> = OnceLock::new();
    static CORE_COUNT: OnceLock<Regex> = OnceLock::new();
    let name = DetectedCpu::from_passport(raw).name;
    let name = name.split('@').next().unwrap_or("");
    let mut name = name.trim().to_ascii_lowercase();
    for mark in ["(r)", "(tm)", "®", "™"] {
        name = name.replace(mark, "");
    }
    let name = GENERATION
        .get_or_init(|| Regex::new(r"^\d{1,2}(?:st|nd|rd|th)\s+gen(?:eration)?\s+").unwrap())
        .replace(&name, "");
    let mut name = name.as_ref();
    if name.starts_with("amd ") {
        for description in [" with radeon", " w/ radeon"] {
            if let Some((model, _)) = name.split_once(description) {
                name = model;
            }
        }
    }
    // Retain k/kf/f, x/x3d, PRO, Plus, and any unknown model tokens.
    let count = CORE_COUNT.get_or_init(|| Regex::new(r"^[0-9]+-?core$").unwrap());
    let words: Vec<_> = name.split_whitespace().collect();
    let mut out = String::new();
    for (i, word) in words.iter().enumerate() {
        if matches!(*word, "processor" | "cpu")
            || (count.is_match(word) && matches!(words.get(i + 1), None | Some(&"processor")))
        {
            continue;
        }
        out.extend(word.chars().filter(char::is_ascii_alphanumeric));
    }
    out
}

fn string<'a>(node: &'a Json, key: &str) -> Option<&'a str> {
    node.get(key)?.as_str()
}

fn parse_spec(node: &Json, sources: &Json) -> Option<Spec> {
    let status = match string(node, "status")? {
        "confirmed" => SpecStatus::Confirmed,
        "absent" => SpecStatus::Absent,
        "not_applicable" => SpecStatus::NotApplicable,
        "unknown" => SpecStatus::Unknown,
        _ => return None,
    };
    let value = string(node, "value").unwrap_or_default();
    let evidence = node.get("sources").and_then(Json::as_array);
    if (status == SpecStatus::Confirmed) == value.is_empty()
        || (matches!(status, SpecStatus::Confirmed | SpecStatus::Absent)
            && evidence.is_none_or(Vec::is_empty))
        || evidence
            .into_iter()
            .flatten()
            .any(|source| source.as_str().is_none_or(|id| sources.get(id).is_none()))
    {
        return None;
    }
    Some(Spec {
        status,
        value: value.to_owned(),
        note: string(node, "note").unwrap_or_default().to_owned(),
    })
}

fn parse_score(run: &Json, version: &str) -> Option<Score> {
    let count = |name| u32::try_from(run.get(name)?.as_int()?).ok();
    let mean = run.get("mean")?.as_f64()?;
    let accepted = count("accepted")?;
    if !mean.is_finite() || mean <= 0. || accepted == 0 || string(run, "version")? != version {
        return None;
    }
    Some(Score {
        mean,
        accepted,
        excluded: count("excluded")?,
        duplicates: count("duplicates")?,
    })
}

impl Catalog {
    fn parse(data: &str) -> Option<Self> {
        let root = Json::parse(data).ok()?;
        if root.get("schema")?.as_int()? != 2 {
            return None;
        }
        let benchmark = root.get("benchmark")?;
        let version = string(benchmark, "version")?;
        let snapshot = string(benchmark, "snapshot")?;
        let sources = root.get("sources")?;
        let mut by_key = BTreeMap::new();
        let mut models = Vec::new();
        for item in root.get("models")?.as_array()? {
            let key = string(item, "key")?;
            let name = string(item, "name")?;
            if key.is_empty()
                || key != model_key(name)
                || by_key.insert(key.to_owned(), models.len()).is_some()
            {
                return None;
            }
            let vendor = match string(item, "vendor")? {
                "intel" => Vendor::Intel,
                "amd" => Vendor::Amd,
                _ => return None,
            };
            let fields = item.get("specs")?;
            let field = |key| parse_spec(fields.get(key)?, sources);
            let score = if let Some(run) = item.get("blender") {
                if !matches!(item.get("identity_confirmed"), Some(Json::Bool(true))) {
                    return None;
                }
                Some(parse_score(run, version)?)
            } else {
                None
            };
            models.push(Cpu {
                name: name.to_owned(),
                vendor,
                product_url: string(item, "product_url").map(str::to_owned),
                specs: Specs {
                    generation: field("generation")?,
                    socket: field("socket")?,
                    cores: field("cores")?,
                    threads: field("threads")?,
                    p_cores: field("p_cores")?,
                    e_cores: field("e_cores")?,
                    base_clock: field("base_clock")?,
                    boost_clock: field("boost_clock")?,
                    l2: field("l2")?,
                    l3: field("l3")?,
                    graphics: field("graphics")?,
                    memory_type: field("memory_type")?,
                    memory_speed: field("memory_speed")?,
                    pbp: field("pbp")?,
                    mtp: field("mtp")?,
                    tdp: field("tdp")?,
                    ppt: field("ppt")?,
                },
                score,
            });
        }
        if models.is_empty() {
            return None;
        }
        for (alias, key) in root.get("aliases")?.as_object()? {
            let index = *by_key.get(key.as_str()?)?;
            if alias != &model_key(alias) || by_key.insert(alias.to_owned(), index).is_some() {
                return None;
            }
        }
        let mut ranked: Vec<_> = models
            .iter()
            .enumerate()
            .filter_map(|(index, cpu)| cpu.score.map(|score| (index, score.mean)))
            .collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        Some(Self {
            models,
            by_key,
            ranked: ranked.into_iter().map(|(index, _)| index).collect(),
            benchmark: Benchmark {
                version: version.into(),
                snapshot: snapshot.into(),
            },
        })
    }

    pub fn models(&self) -> &[Cpu] {
        &self.models
    }

    pub fn find(&self, name: &str) -> Option<usize> {
        self.by_key.get(&model_key(name)).copied()
    }

    pub fn search(&self, query: &str) -> Vec<usize> {
        let query = model_key(query);
        if query.is_empty() {
            return Vec::new();
        }
        let mut ranks = vec![u8::MAX; self.models.len()];
        for (key, &index) in &self.by_key {
            let rank = if key == &query {
                0
            } else if key.ends_with(&query) {
                1
            } else if key.contains(&query) {
                2
            } else {
                continue;
            };
            ranks[index] = ranks[index].min(rank);
        }
        let mut matches: Vec<_> = ranks
            .into_iter()
            .enumerate()
            .filter_map(|(index, rank)| (rank != u8::MAX).then_some((rank, index)))
            .collect();
        matches.sort_unstable();
        matches.into_iter().map(|(_, index)| index).collect()
    }
}

pub fn embedded() -> Option<&'static Catalog> {
    static DATA: OnceLock<Option<Catalog>> = OnceLock::new();
    DATA.get_or_init(|| Catalog::parse(CATALOG_BYTES)).as_ref()
}

pub fn difference(cpu: Option<Score>, baseline: Option<Score>) -> Option<f64> {
    Some((cpu?.mean / baseline?.mean - 1.) * 100.)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_desktop_skus_and_windows_cpu_names_resolve() {
        let catalog = embedded().unwrap();
        assert_eq!(catalog.models().len(), 240);
        assert_eq!(catalog.benchmark.version, "4.5.0");
        assert!(catalog.find("Intel Core i9 13900HK").is_none());
        let exact = catalog
            .find("11th Gen Intel(R) Core(TM) i7-11700K @ 3.60GHz")
            .unwrap();
        assert_eq!(catalog.models()[exact].specs.socket.value, "LGA1200");
        for variant in ["i7-11700KF", "i7-11700F"] {
            assert_ne!(
                catalog.find(&format!("Intel Core {variant}")).unwrap(),
                exact
            );
        }
        for name in [
            "Intel Celeron G6900",
            "Intel Core i3 processor 14100",
            "AMD Ryzen 7 9700X 8-Core Processor",
        ] {
            let model = &catalog.models()[catalog.find(name).unwrap()];
            assert!(!model.specs.memory_type.value.is_empty(), "{name}");
        }
        assert!(catalog.find("Intel Core Ultra 7 270K").is_none());
        let name = "Intel(R) Core(TM) Ultra 7 270K Plus";
        let passport = crate::passport::parse_output(
            r#"WSD_PASSPORT {"cpu":"Intel(R) Core(TM) Ultra 7 270K Plus","cores":24,"threads":24}"#,
        )
        .unwrap();
        assert_eq!(catalog.find(&passport.cpu), catalog.find(name));
        assert_eq!(
            DetectedCpu::from_passport(&passport.cpu).topology,
            Some((24, 24))
        );
        assert!(catalog.find(&format!("{name} · ES")).is_none());
        assert!(catalog.find(&format!("{name} · 24C/24T ES")).is_none());
    }

    #[test]
    fn passport_values_and_distinct_missing_states_cover_both_vendors() {
        let catalog = embedded().unwrap();
        let model = |name| &catalog.models()[catalog.find(name).unwrap()];
        for (name, pbp, mtp, l2) in [
            ("Intel Core Ultra 7 270K Plus", "125", "250", "40"),
            ("Intel Core i7-12700", "65", "180", "12"),
            ("Intel Core i7-14700K", "125", "253", "28"),
        ] {
            let fields = &model(name).specs;
            assert_eq!(fields.pbp.value, pbp);
            assert_eq!(fields.mtp.value, mtp);
            assert_eq!(fields.l2.value, l2);
            assert_eq!(fields.tdp.status, SpecStatus::NotApplicable);
        }
        let amd = &model("AMD Ryzen 9 9950X3D").specs;
        assert_eq!(amd.tdp.value, "170");
        assert_eq!(amd.ppt.value, "200");
        assert_eq!(amd.pbp.status, SpecStatus::NotApplicable);
        assert!(amd.memory_speed.note.contains("4×2R: DDR5 3600"));
        assert_eq!(
            model("Intel Core i3-14100F").specs.graphics.status,
            SpecStatus::Absent
        );
        assert_eq!(
            model("Intel Core i5-4470").specs.l2.status,
            SpecStatus::Unknown
        );
        assert_eq!(model("AMD Ryzen 5 8500G").specs.e_cores.value, "4 Zen 4c");
    }

    #[test]
    #[ignore = "Static byte verification of the final portable EXE in its clean directory"]
    fn release_executable_contains_exact_catalog() {
        let path = std::path::PathBuf::from(std::env::var_os("WSD_SHIPPING_EXE").unwrap());
        assert_eq!(path.file_name().unwrap(), "WinDiag.exe");
        assert_eq!(
            std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
            1
        );
        let pe = std::fs::read(path).unwrap();
        assert!(pe.starts_with(b"MZ"));
        let data = CATALOG_BYTES.as_bytes();
        let start = pe.windows(64).position(|head| head == &data[..64]).unwrap();
        assert_eq!(&pe[start..start + data.len()], data);
        let catalog = embedded().unwrap();
        println!(
            "Portable embedded catalog: {} CPUs, {} ranked",
            catalog.models().len(),
            catalog.ranked.len()
        );
    }

    #[test]
    fn missing_run_never_ranks_or_becomes_a_baseline() {
        let catalog = embedded().unwrap();
        let (missing, _) = catalog
            .models()
            .iter()
            .enumerate()
            .find(|(_, cpu)| cpu.score.is_none())
            .unwrap();
        assert!(!catalog.ranked.contains(&missing));
        let score = catalog.models()[catalog.ranked[0]].score;
        assert_eq!(difference(None, score), None);
        assert_eq!(difference(score, None), None);
        assert_eq!(difference(score, score), Some(0.));
    }
}
