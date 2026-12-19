//! A manifest binds one workload to an exact source inventory and one or
//! more immutable captures. Recheck the bytes on every scan, including
//! warm scans, independently of cached static diagnoses.
use super::{
    aggregate::{Budget, Totals, compare},
    symbols::Symbols,
    *,
};
use crate::{errors::NyxResult, summary::GlobalSummaries, utils::ext::lowercase_ext};
use serde::de::{Error, MapAccess, Visitor};
use serde_json::value::RawValue;
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::OnceLock,
};

const MIB: usize = 1 << 20;
const MAX_MANIFEST: usize = 2 * MIB;
const MAX_CAPTURES: usize = 8;
const MAX_RUNS: usize = 12;
const MAX_SOURCES: usize = 16_384;
const MAX_IO: usize = 256 * MIB;
const SUFFIX: &str = ".nyx-cpu.json";
const PROFILE: &str = ".speedscope.json";

type Hashes = BTreeMap<String, String>;
type FileHash<'a> = &'a dyn Fn(&Path) -> Option<blake3::Hash>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    profile: String,
    profile_blake3: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u8,
    metric: String,
    workload: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    environment: Option<String>,
    profile: String,
    profile_blake3: String,
    #[serde(
        default,
        deserialize_with = "repeats",
        skip_serializing_if = "Vec::is_empty"
    )]
    repeats: Vec<Run>,
    #[serde(deserialize_with = "sources")]
    sources: Hashes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    before: Option<Box<RawValue>>,
}

fn repeats<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Run>, D::Error> {
    struct Repeats;
    impl<'de> Visitor<'de> for Repeats {
        type Value = Vec<Run>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an array of CPU captures")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<Run>, A::Error> {
            let mut runs = Vec::new();
            while let Some(v) = seq.next_element::<&RawValue>()? {
                if runs.len() + 1 >= MAX_RUNS || !v.get().starts_with('{') {
                    return Err(A::Error::custom("invalid repeated captures"));
                }
                runs.push(serde_json::from_str(v.get()).map_err(A::Error::custom)?);
            }
            Ok(runs)
        }
    }
    d.deserialize_seq(Repeats)
}

fn sources<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Hashes, D::Error> {
    struct Unique;
    impl<'de> Visitor<'de> for Unique {
        type Value = Hashes;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("unique source paths with BLAKE3 digests")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Hashes, A::Error> {
            let mut out = Hashes::new();
            while let Some((path, hash)) = m.next_entry::<String, String>()? {
                if out.len() >= MAX_SOURCES
                    || !safe_path(&path)
                    || !valid_hash(&hash)
                    || out.insert(path, hash).is_some()
                {
                    return Err(A::Error::custom("invalid source inventory"));
                }
            }
            Ok(out)
        }
    }
    d.deserialize_map(Unique)
}

fn safe_path(s: &str) -> bool {
    safe_text(s, 1024)
        && !s.contains(['\\', ':'])
        && s.split('/').all(|p| !matches!(p, "" | "." | ".."))
}

fn valid_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

#[derive(Clone, Copy, Debug)]
struct Problem(&'static str, &'static str);

type Checked<T> = Result<T, Problem>;
fn invalid(message: &'static str) -> Problem {
    Problem("invalid", message)
}
fn stale(message: &'static str) -> Problem {
    Problem("stale", message)
}
fn limit(message: &'static str) -> Problem {
    Problem("limit", message)
}

impl Manifest {
    fn parse(bytes: &[u8]) -> Checked<Self> {
        if bytes.iter().find(|v| !v.is_ascii_whitespace()) != Some(&b'{') {
            return Err(invalid("Expected a CPU manifest object"));
        }
        let m: Self = serde_json::from_slice(bytes)
            .map_err(|_| invalid("Invalid CPU manifest or source inventory"))?;
        m.validate()?;
        Ok(m)
    }
    fn validate(&self) -> Checked<()> {
        if self.version != 1 || self.metric != "cpu_time" {
            return Err(Problem(
                "unsupported",
                "Expected a version 1 sampled CPU time manifest",
            ));
        }
        if self.workload.trim().is_empty()
            || !safe_text(&self.workload, 128)
            || self
                .environment
                .as_deref()
                .is_some_and(|s| s.trim().is_empty() || !safe_text(s, 128))
            || self.sources.is_empty()
        {
            return Err(invalid(
                "Expected a workload, source digests and a valid optional environment",
            ));
        }
        if self.repeats.len() >= MAX_RUNS {
            return Err(limit("At most 12 CPU runs per workload"));
        }
        let mut seen = HashSet::new();
        for (path, digest) in self.runs() {
            if !safe_path(path) || !path.ends_with(PROFILE) || !valid_hash(digest) {
                return Err(invalid(
                    "Expected a project-relative .speedscope.json path and BLAKE3 digest",
                ));
            }
            if !seen.insert(digest) {
                return Err(invalid("A CPU capture cannot count as multiple runs"));
            }
        }
        Ok(())
    }
    fn runs(&self) -> impl Iterator<Item = (&str, &str)> {
        std::iter::once((self.profile.as_str(), self.profile_blake3.as_str())).chain(
            self.repeats
                .iter()
                .map(|r| (r.profile.as_str(), r.profile_blake3.as_str())),
        )
    }
}

// Only open exact entries supplied by the normal walker. Never join an
// untrusted capture path to the filesystem or follow a frame's file path.
struct Inputs<'a> {
    root: &'a Path,
    files: HashMap<String, &'a Path>,
    pass1: Option<FileHash<'a>>,
    complete: bool,
    remaining: usize,
}

impl<'a> Inputs<'a> {
    fn new(root: &'a Path, files: &'a [PathBuf], pass1: Option<FileHash<'a>>) -> Self {
        let mut complete = true;
        let files = files
            .iter()
            .filter_map(|p| {
                let Some(path) = p.strip_prefix(root).ok().and_then(Path::to_str) else {
                    if lowercase_ext(p).is_some() {
                        complete = false;
                    }
                    return None;
                };
                Some((path.replace(std::path::MAIN_SEPARATOR, "/"), p.as_path()))
            })
            .collect();
        Self {
            root,
            files,
            pass1,
            complete,
            remaining: MAX_IO,
        }
    }

    fn read(&mut self, key: &str, cap: usize) -> Checked<(Vec<u8>, String)> {
        let missing = stale("A required input is missing, excluded or outside the scan scope");
        let path = *self.files.get(key).ok_or(missing)?;
        if !safe_path(key) || !path.is_file() || path.canonicalize().ok().as_deref() != Some(path) {
            return Err(missing);
        }
        let max = cap.min(self.remaining);
        let mut bytes = vec![];
        let file = fs::File::open(path).map_err(|_| missing)?;
        if file.metadata().map_err(|_| missing)?.len() > max as u64 {
            return Err(limit("CPU review input limit exceeded"));
        }
        file.take(max as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| missing)?;
        if bytes.len() > max {
            return Err(limit("CPU review input limit exceeded"));
        }
        self.remaining -= bytes.len();
        let digest = blake3::hash(&bytes);
        if self
            .pass1
            .is_some_and(|file_hash| file_hash(path) != Some(digest))
        {
            return Err(stale("CPU review inputs changed during the scan"));
        }
        Ok((bytes, digest.to_hex().to_string()))
    }

    fn inventory(&mut self) -> Checked<(Hashes, HashMap<String, Vec<u8>>)> {
        if !self.complete {
            return Err(stale(
                "Source inventory includes a path that cannot be represented",
            ));
        }
        let mut paths = self
            .files
            .iter()
            .filter(|(_, p)| {
                matches!(
                    lowercase_ext(p),
                    Some("py" | "rs" | "java" | "go" | "js" | "ts" | "php" | "rb" | "c" | "cpp")
                )
            })
            .map(|(k, _)| k.clone())
            .collect::<Vec<_>>();
        paths.sort_unstable();
        if paths.len() > MAX_SOURCES {
            return Err(limit("Too many source files for CPU review"));
        }
        let mut sources = Hashes::new();
        let mut bytes = HashMap::new();
        for path in paths {
            let (data, hash) = self.read(&path, 16 * MIB)?;
            sources.insert(path.clone(), hash);
            if self.pass1.is_some() {
                bytes.insert(path, data);
            }
        }
        Ok((sources, bytes))
    }

    fn samples(&mut self, name: &str, digest: &str) -> Checked<samples::Samples> {
        let (bytes, hash) = self.read(name, 16 * MIB)?;
        if hash != digest {
            return Err(stale("The sampled profile changed after capture"));
        }
        samples::parse(&bytes).map_err(invalid)
    }

    // Historical sources can differ. Use only the validated total duration
    // of each before run. Its frames must never receive current ranks.
    fn before(&mut self, m: &Manifest, raw: &RawValue) -> Checked<Vec<u64>> {
        let previous = Manifest::parse(raw.get().as_bytes())?;
        if previous.before.is_some()
            || m.workload != previous.workload
            || m.environment.is_none()
            || m.environment != previous.environment
        {
            return Err(invalid(
                "Comparison requires the same fixed workload and environment",
            ));
        }
        let mut budget = Budget::default();
        let mut values = Vec::new();
        for (path, hash) in previous.runs() {
            if m.runs().any(|(_, other)| hash == other) {
                return Err(invalid(
                    "Comparison requires distinct before and after captures",
                ));
            }
            let run = self.samples(path, hash)?;
            values.push(budget.charge(&run).map_err(limit)?);
        }
        Ok(values)
    }

    fn review(&mut self, key: &str, hashes: &Hashes, symbols: &Symbols) -> Checked<CpuProfile> {
        let (bytes, hash) = self.read(key, MAX_MANIFEST)?;
        let m = Manifest::parse(&bytes)?;
        if m.sources != *hashes {
            return Err(stale(
                "Source files changed after capture or the scan scope differs",
            ));
        }
        let mut totals = Totals::default();
        let mut values = Vec::new();
        for (name, digest) in m.runs() {
            let run = self.samples(name, digest)?;
            values.push(totals.add(self.root, symbols, run).map_err(limit)?);
        }
        let mut report = CpuProfile {
            manifest: key.into(),
            workload: Some(m.workload.clone()),
            status: "ready".into(),
            capture_id: Some(hash),
            runs: values.len(),
            ..Default::default()
        };
        totals.finish(&mut report, symbols);
        if let Some(raw) = &m.before {
            match self.before(&m, raw) {
                Ok(previous) => report.comparison = Some(compare(&previous, &values)),
                Err(Problem(_, message)) => {
                    report.issue = Some(format!("Comparison unavailable. {message}"))
                }
            }
        }
        Ok(report)
    }
}

fn rejected(manifest: &str, problem: Problem) -> CpuProfile {
    CpuProfile {
        manifest: if safe_path(manifest) {
            manifest.into()
        } else {
            "CPU manifest".into()
        },
        status: problem.0.into(),
        issue: Some(problem.1.into()),
        ..Default::default()
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_profiles(
    slot: Option<&OnceLock<Vec<CpuProfile>>>,
    root: &Path,
    files: &[PathBuf],
    cfg: &Config,
    summaries: Option<&GlobalSummaries>,
    file_hash: FileHash<'_>,
    diags: &[Diag],
) {
    let Some(slot) = slot else { return };
    if cfg.advisory.performance != PerformanceMode::Full {
        return;
    }
    let mut manifests: Vec<_> = files
        .iter()
        .filter_map(|p| {
            let name = p.file_name()?.to_str()?;
            if !name.ends_with(SUFFIX) {
                return None;
            }
            Some(
                p.strip_prefix(root)
                    .ok()?
                    .to_str()?
                    .replace(std::path::MAIN_SEPARATOR, "/"),
            )
        })
        .collect();
    if manifests.is_empty() {
        return;
    }
    manifests.sort_unstable();
    manifests.dedup();
    let mut out = vec![];
    if manifests.len() > MAX_CAPTURES {
        out.push(rejected(
            "CPU profiles",
            limit("At most eight CPU manifests per scan"),
        ));
    } else if let Some(summaries) = summaries.filter(|_| cpu_enabled(cfg)) {
        let mut input = Inputs::new(root, files, Some(file_hash));
        let verified = input.inventory().and_then(|(hashes, sources)| {
            Symbols::build(root, summaries, diags, &sources)
                .map(|symbols| (hashes, symbols))
                .map_err(limit)
        });
        for key in manifests {
            let report = match &verified {
                Ok((hashes, symbols)) => input.review(&key, hashes, symbols),
                Err(problem) => Err(*problem),
            };
            out.push(report.unwrap_or_else(|problem| rejected(&key, problem)));
        }
    } else {
        out.extend(manifests.iter().map(|key| {
            rejected(
                key,
                Problem(
                    "unsupported",
                    "CPU profiles require CFG, taint or full analysis",
                ),
            )
        }));
    }
    let _ = slot.set(out);
}

// This command records evidence supplied by the caller. It never runs the
// project, starts a profiler or modifies the user's source tree.
pub(crate) fn capture_manifest(opts: crate::cli::CpuProfileArgs, cfg: &Config) -> NyxResult<()> {
    let root = opts.root.canonicalize()?;
    if !root.is_dir() {
        return Err("CPU profile root must be a project directory".into());
    }
    let (files, _, walk) = crate::walk::collect_scan_inputs(&root, cfg);
    if walk.is_err() {
        return Err("Could not enumerate CPU profile inputs".into());
    }
    let mut input = Inputs::new(&root, &files, None);
    let build = || -> Checked<String> {
        let key = |value: &str| -> Checked<String> {
            let path = Path::new(value);
            let relative = if path.is_absolute() {
                path.strip_prefix(&root)
                    .map_err(|_| invalid("Capture must be inside the scan root"))?
            } else {
                path
            };
            let key = relative
                .strip_prefix(".")
                .unwrap_or(relative)
                .to_str()
                .ok_or_else(|| invalid("Expected a UTF-8 path"))?
                .replace(std::path::MAIN_SEPARATOR, "/");
            if !safe_path(&key) {
                return Err(invalid("Expected a project-relative file path"));
            }
            Ok(key)
        };
        let (sources, _) = input.inventory()?;
        if opts.repeat.len() >= MAX_RUNS {
            return Err(limit("At most 12 CPU runs per workload"));
        }
        let mut budget = Budget::default();
        let mut run = |path: &str| -> Checked<Run> {
            let profile = key(path)?;
            if !profile.ends_with(PROFILE) {
                return Err(invalid("Expected a .speedscope.json file"));
            }
            let (bytes, profile_blake3) = input.read(&profile, 16 * MIB)?;
            budget
                .charge(&samples::parse(&bytes).map_err(invalid)?)
                .map_err(limit)?;
            Ok(Run {
                profile,
                profile_blake3,
            })
        };
        let Run {
            profile,
            profile_blake3,
        } = run(&opts.profile)?;
        let repeats = opts.repeat.iter().map(|s| run(s)).collect::<Checked<_>>()?;
        let mut m = Manifest {
            version: 1,
            metric: "cpu_time".into(),
            workload: opts.workload,
            environment: opts.environment,
            profile,
            profile_blake3,
            repeats,
            sources,
            before: None,
        };
        m.validate()?;
        if let Some(path) = opts.before {
            let (bytes, _) = input.read(&key(&path)?, MAX_MANIFEST)?;
            let mut before = Manifest::parse(&bytes)?;
            before.before = None;
            let raw = serde_json::value::to_raw_value(&before)
                .map_err(|_| invalid("Cannot serialize baseline"))?;
            input.before(&m, &raw)?;
            m.before = Some(raw);
        }
        let output =
            serde_json::to_string_pretty(&m).map_err(|_| invalid("Cannot serialize manifest"))?;
        if output.len() >= MAX_MANIFEST {
            return Err(limit("CPU manifest exceeds 2 MiB"));
        }
        Ok(output)
    };
    let output =
        build().map_err(|Problem(_, message)| crate::errors::NyxError::Msg(message.into()))?;
    println!("{output}");
    Ok(())
}
