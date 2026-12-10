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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormFactor {
    Desktop,
    Mobile,
    Both,
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FormFilter {
    #[default]
    All,
    Desktop,
    Mobile,
}

impl FormFactor {
    pub fn matches(self, filter: FormFilter) -> bool {
        match filter {
            FormFilter::All => true,
            FormFilter::Desktop => matches!(self, Self::Desktop | Self::Both),
            FormFilter::Mobile => matches!(self, Self::Mobile | Self::Both),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Score {
    pub mean: f64,
    pub min: f64,
    pub max: f64,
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
    pub form: FormFactor,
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
    let min = run.get("min")?.as_f64()?;
    let max = run.get("max")?.as_f64()?;
    let accepted = count("accepted")?;
    if ![min, mean, max]
        .into_iter()
        .all(|v| v.is_finite() && v > 0.)
        || !(min..=max).contains(&mean)
        || accepted == 0
        || string(run, "version")? != version
    {
        return None;
    }
    Some(Score {
        mean,
        min,
        max,
        accepted,
        excluded: count("excluded")?,
        duplicates: count("duplicates")?,
    })
}

impl Catalog {
    fn parse(data: &str) -> Option<Self> {
        let root = Json::parse(data).ok()?;
        if root.get("schema")?.as_int()? != 3 {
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
            let form = match string(item, "form")? {
                "desktop" => FormFactor::Desktop,
                "mobile" => FormFactor::Mobile,
                "both" => FormFactor::Both,
                "unknown" => FormFactor::Unknown,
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
                form,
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
            if let Some(rank) = search_rank(key, &query) {
                ranks[index] = ranks[index].min(rank);
            }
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

fn search_rank(key: &str, query: &str) -> Option<u8> {
    if key == query {
        Some(0)
    } else if key.ends_with(query) {
        Some(1)
    } else if key.contains(query) {
        Some(2)
    } else if query.len() >= 4 && query.len() <= key.len() + 1 {
        let (key, query) = (key.as_bytes(), query.as_bytes());
        let lengths = (query.len() - 1)..=(query.len() + 1).min(key.len());
        lengths
            .clone()
            .filter_map(|len| one_edit_penalty(&key[key.len() - len..], query))
            .min()
            .map(|penalty| 3 + penalty)
            .or_else(|| {
                lengths
                    .flat_map(|len| key.windows(len))
                    .filter_map(|window| one_edit_penalty(window, query))
                    .min()
                    .map(|penalty| 5 + penalty)
            })
    } else {
        None
    }
}

// Keys and queries contain only ASCII letters and digits after model_key.
fn one_edit_penalty(a: &[u8], b: &[u8]) -> Option<u8> {
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let prefix = short.iter().zip(long).take_while(|(x, y)| x == y).count();
    let (short, long) = (&short[prefix..], &long[prefix..]);
    match long.len() - short.len() {
        // Prefer a swap of adjacent model characters over a changed character.
        0 if short.len() >= 2
            && short[0] == long[1]
            && short[1] == long[0]
            && short[2..] == long[2..] =>
        {
            Some(0)
        }
        0 if !short.is_empty() && short[1..] == long[1..] => Some(1),
        1 if short == &long[1..] => Some(1),
        _ => None,
    }
}

pub fn embedded() -> Option<&'static Catalog> {
    static DATA: OnceLock<Option<Catalog>> = OnceLock::new();
    DATA.get_or_init(|| {
        crate::lifecycle::measure(
            crate::lifecycle::Log::Startup,
            "offline-cpu-catalog",
            || Catalog::parse(CATALOG_BYTES),
        )
    })
    .as_ref()
}

pub fn relative(cpu: Option<Score>, baseline: Option<Score>) -> Option<f64> {
    Some(cpu?.mean / baseline?.mean * 100.)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v130_offline_catalog_keeps_required_search_queries() {
        let catalog = embedded().expect("embedded CPU catalog");
        for (query, expected) in [
            ("144", "i5-14490F"),
            ("1449", "i5-14490F"),
            ("14490F", "i5-14490F"),
            ("i5 14490", "i5-14490F"),
            ("14700K", "i7-14700K"),
            ("270K", "270K Plus"),
            ("270K Plus", "270K Plus"),
            ("6600H", "6600H"),
        ] {
            assert!(
                catalog
                    .search(query)
                    .iter()
                    .any(|&i| catalog.models[i].name.contains(expected)),
                "{query}: {expected} not found"
            );
        }
    }

    #[test]
    fn i5_14490f_is_an_exact_unscored_desktop_sku_and_search_ranks_literals_first() {
        let catalog = embedded().unwrap();
        let index = catalog.find("Intel(R) Core(TM) i5-14490F").unwrap();
        let cpu = &catalog.models()[index];
        assert_eq!(cpu.name, "Intel Core i5-14490F");
        assert_eq!(cpu.vendor, Vendor::Intel);
        assert!(cpu.form.matches(FormFilter::Desktop));
        assert!(!cpu.form.matches(FormFilter::Mobile));
        assert_eq!(cpu.specs.cores.value, "10");
        assert_eq!(cpu.specs.threads.value, "16");
        assert_eq!(cpu.specs.l2.value, "9.5");
        assert_eq!(cpu.specs.mtp.value, "148");
        assert!(cpu.score.is_none());
        for query in ["1449", "14490f", "i5 14490", "I5--14490 F", "14409f"] {
            assert_eq!(
                catalog.search(query).first().copied(),
                Some(index),
                "{query}"
            );
        }
        let matches = catalog.search("14700K");
        assert_eq!(matches[0], catalog.find("Intel Core i7-14700K").unwrap());
        assert!(matches.contains(&catalog.find("Intel Core i7-14700KF").unwrap()));
        for (key, query, rank) in [
            ("intelcorei514490f", "intelcorei514490f", 0),
            ("intelcorei514490f", "14490f", 1),
            ("intelcorei514490f", "1449", 2),
            ("intelcorei514490f", "14409f", 3),
            ("intelcorei514490f", "14489", 6),
        ] {
            assert_eq!(search_rank(key, query), Some(rank));
        }
        assert!(search_rank("intelcorei514490f", "zz00000").is_none());
    }

    #[test]
    fn exact_desktop_skus_and_windows_cpu_names_resolve() {
        let catalog = embedded().unwrap();
        assert!(catalog.models().len() >= 1000);
        assert_eq!(catalog.benchmark.version, "4.5.0");
        assert_eq!(
            catalog.models()[catalog.find("Intel Core i9 13900HK").unwrap()].form,
            FormFactor::Mobile
        );
        for name in [
            "Intel Core i7-7700",
            "Intel Core i7-8700K",
            "Intel Core i5-9400F",
            "AMD Ryzen 5 1600",
            "AMD Ryzen 7 2700X",
            "AMD Ryzen 5 3600",
        ] {
            assert_eq!(
                catalog.models()[catalog.find(name).unwrap_or_else(|| panic!("{name}"))].form,
                FormFactor::Desktop
            );
        }
        for cpu in catalog.models() {
            if let Some(score) = cpu.score {
                assert!(
                    (score.min..=score.max).contains(&score.mean),
                    "{}",
                    cpu.name
                );
            }
        }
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
        assert_eq!(relative(None, score), None);
        assert_eq!(relative(score, None), None);
        assert_eq!(relative(score, score), Some(100.));
    }
}
