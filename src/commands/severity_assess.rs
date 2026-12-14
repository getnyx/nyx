//! Offline severity assessment over a saved Nyx report and adjudicated evidence.

#[path = "review_model.rs"]
mod model;

use crate::errors::{NyxError, NyxResult};
use model::ReviewModel;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, DeserializeOwned, MapAccess, Visitor},
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

const INPUT_LIMIT: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
enum Tier {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Tier {
    fn level(self) -> f64 {
        self as u8 as f64 / 4.0
    }

    fn promote(self) -> Self {
        match self {
            Self::Informational => Self::Low,
            Self::Low => Self::Medium,
            Self::Medium => Self::High,
            _ => self,
        }
    }

    fn demote(self) -> Self {
        match self {
            Self::Critical => Self::High,
            Self::High => Self::Medium,
            Self::Medium => Self::Low,
            Self::Low => Self::Informational,
            Self::Informational => self,
        }
    }
}

#[derive(Deserialize)]
struct Scan {
    findings: Vec<Finding>,
}

#[derive(Deserialize)]
struct Finding {
    finding_id: Option<String>,
    stable_hash: Option<u64>,
    path: String,
    line: usize,
    severity: Tier,
    confidence: Option<Confidence>,
    #[serde(default)]
    suppressed: bool,
    #[serde(default)]
    triage_state: String,
}

#[derive(Deserialize)]
enum Confidence {
    Low,
    Medium,
    High,
}

impl Finding {
    fn aliases(&self) -> [Option<String>; 2] {
        [
            self.finding_id
                .as_ref()
                .filter(|id| !id.trim().is_empty())
                .cloned(),
            self.stable_hash
                .filter(|hash| *hash != 0)
                .map(|hash| format!("stable-{hash:016x}")),
        ]
    }

    fn reference(&self) -> String {
        format!("{}:{}", self.path, self.line)
    }

    fn confidence(&self) -> f64 {
        match self.confidence {
            Some(Confidence::Low) => 1.0 / 3.0,
            Some(Confidence::Medium) => 2.0 / 3.0,
            Some(Confidence::High) => 1.0,
            None => 0.0,
        }
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Context {
    #[serde(skip_serializing_if = "Option::is_none")]
    component: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trust_boundary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    affected_data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    category: Option<String>,
}

impl Context {
    fn populated(&self) -> usize {
        [
            &self.component,
            &self.trust_boundary,
            &self.affected_data,
            &self.category,
        ]
        .into_iter()
        .filter(|value| value.as_ref().is_some_and(|text| !text.trim().is_empty()))
        .count()
    }

    fn shared(&self, other: &Self) -> Self {
        fn same(left: &Option<String>, right: &Option<String>) -> Option<String> {
            left.as_ref()
                .filter(|value| !value.trim().is_empty() && Some(*value) == right.as_ref())
                .cloned()
        }

        Self {
            component: same(&self.component, &other.component),
            trust_boundary: same(&self.trust_boundary, &other.trust_boundary),
            affected_data: same(&self.affected_data, &other.affected_data),
            category: same(&self.category, &other.category),
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FindingEvidence {
    context: Context,
    affected_scope_confirmed: bool,
    mitigation_confirmed: bool,
    corroborated: bool,
    reviewed_severity: Option<Tier>,
    references: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupEvidence {
    finding_ids: Vec<String>,
    combined_impact_confirmed: bool,
    reviewed_severity: Tier,
    references: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    schema_version: u32,
    scan_blake3: String,
    #[serde(default, deserialize_with = "unique_finding_evidence")]
    findings: BTreeMap<String, FindingEvidence>,
    #[serde(default)]
    groups: Vec<GroupEvidence>,
}

fn unique_finding_evidence<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, FindingEvidence>, D::Error> {
    struct Unique;

    impl<'de> Visitor<'de> for Unique {
        type Value = BTreeMap<String, FindingEvidence>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("evidence keyed by unique finding IDs")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut items = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, FindingEvidence>()? {
                if items.insert(key.clone(), value).is_some() {
                    return Err(de::Error::custom(format!("duplicate evidence for {key:?}")));
                }
            }
            Ok(items)
        }
    }

    deserializer.deserialize_map(Unique)
}

struct CandidateGroup {
    finding_ids: Vec<String>,
    context: Context,
    features: Vec<[f64; 6]>,
    affinity: Vec<Vec<f64>>,
    summary: [f64; 6],
    reviewed_severity: Tier,
    confirmed: bool,
    maximum: Tier,
    references: Vec<String>,
}

impl CandidateGroup {
    fn label(&self) -> usize {
        if !self.confirmed || self.reviewed_severity <= self.maximum {
            0
        } else if self.reviewed_severity == Tier::Critical {
            2
        } else {
            1
        }
    }
}

#[derive(Serialize)]
struct Assessment {
    finding_id: String,
    stock_severity: Tier,
    effective_severity: Tier,
    supporting_references: Vec<String>,
}

#[derive(Serialize)]
struct GroupAssessment {
    finding_ids: Vec<String>,
    shared_context: Context,
    effective_severity: Tier,
    model_corroborated: bool,
    supporting_references: Vec<String>,
}

#[derive(Serialize)]
struct Assessments {
    schema_version: u32,
    scan_blake3: String,
    evidence_blake3: String,
    model_blake3: String,
    score_threshold: f64,
    findings: Vec<Assessment>,
    critical_groups: Vec<GroupAssessment>,
}

#[derive(Serialize)]
struct FindingExample {
    features: [f64; 6],
    label: usize,
}

#[derive(Serialize)]
struct GroupExample {
    members: Vec<[f64; 6]>,
    affinity: Vec<Vec<f64>>,
    summary: [f64; 6],
    label: usize,
}

#[derive(Serialize)]
struct Examples<'a> {
    schema_version: u32,
    scan_blake3: String,
    incident_family: &'a str,
    finding: Vec<FindingExample>,
    group: Vec<GroupExample>,
}

fn read_bytes(path: &Path) -> NyxResult<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(INPUT_LIMIT + 1).read_to_end(&mut bytes))
        .map_err(|error| NyxError::Msg(format!("{}: {error}", path.display())))?;
    if bytes.len() as u64 > INPUT_LIMIT {
        return Err(NyxError::Msg(format!(
            "{} exceeds the JSON input limit",
            path.display()
        )));
    }
    Ok(bytes)
}

fn parse<T: DeserializeOwned>(bytes: &[u8], path: &Path) -> NyxResult<T> {
    serde_json::from_slice(bytes)
        .map_err(|error| NyxError::Msg(format!("{}: {error}", path.display())))
}

fn checked_evidence(
    items: &[Finding],
    evidence: &mut Evidence,
) -> Result<BTreeMap<String, usize>, String> {
    if evidence.schema_version != 1 {
        return Err("expected evidence schema version 1".into());
    }

    let active: Vec<_> = items
        .iter()
        .enumerate()
        .filter(|(_, finding)| {
            !finding.suppressed && !super::scan::is_terminal_triage_state(&finding.triage_state)
        })
        .map(|(index, finding)| (index, finding.aliases()))
        .collect();
    let mut aliases = BTreeMap::new();
    for (index, keys) in &active {
        for alias in keys.iter().flatten() {
            aliases
                .entry(alias.as_str())
                .and_modify(|owner| {
                    if *owner != Some(*index) {
                        *owner = None;
                    }
                })
                .or_insert(Some(*index));
        }
    }

    let mut ids = BTreeMap::new();
    let mut canonical = vec![None; items.len()];
    for (index, keys) in &active {
        let id = keys
            .iter()
            .flatten()
            .map(String::as_str)
            .find(|alias| aliases.get(alias) == Some(&Some(*index)))
            .ok_or_else(|| {
                format!(
                    "finding at {} has no unique identity",
                    items[*index].reference()
                )
            })?;
        ids.insert(id.to_owned(), *index);
        canonical[*index] = Some(id);
    }
    let resolve = |key: &str, source: &str| match aliases.get(key) {
        Some(Some(index)) => Ok(canonical[*index]
            .expect("active finding has a canonical ID")
            .to_owned()),
        Some(None) => Err(format!("{source} refers to ambiguous finding {key:?}")),
        None => Err(format!(
            "{source} refers to unknown or suppressed finding {key:?}"
        )),
    };

    for (key, record) in std::mem::take(&mut evidence.findings) {
        let id = resolve(&key, "finding evidence")?;
        if (record.affected_scope_confirmed
            || record.mitigation_confirmed
            || record.corroborated
            || record.reviewed_severity.is_some())
            && !has_references(&record.references)
        {
            return Err(format!(
                "finding evidence for {id:?} needs supporting references"
            ));
        }
        if evidence.findings.insert(id.clone(), record).is_some() {
            return Err(format!("duplicate evidence for {id:?}"));
        }
    }
    for group in &mut evidence.groups {
        for member in &mut group.finding_ids {
            *member = resolve(member, "group")?;
        }
    }
    Ok(ids)
}

fn has_references(references: &[String]) -> bool {
    !references.is_empty() && references.iter().all(|value| !value.trim().is_empty())
}

fn feature_vector(finding: &Finding, record: &FindingEvidence) -> [f64; 6] {
    [
        finding.severity.level(),
        finding.confidence(),
        u8::from(record.affected_scope_confirmed) as f64,
        u8::from(record.mitigation_confirmed) as f64,
        u8::from(record.corroborated) as f64,
        record.context.populated() as f64 / 4.0,
    ]
}

fn groups(
    items: &[Finding],
    ids: &BTreeMap<String, usize>,
    evidence: &Evidence,
) -> Result<Vec<CandidateGroup>, String> {
    let mut seen = BTreeSet::new();
    let mut candidates = Vec::new();
    for group in &evidence.groups {
        let mut members = group.finding_ids.clone();
        members.sort_unstable();
        if !(2..=4).contains(&members.len()) || members.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("a group must refer to two to four distinct findings".into());
        }
        if !seen.insert(members.clone()) {
            return Err(format!("duplicated group for {members:?}"));
        }
        if !has_references(&group.references) {
            return Err(format!("group {members:?} needs supporting references"));
        }
        let rows = members
            .iter()
            .map(|id| {
                let index = ids
                    .get(id)
                    .ok_or_else(|| format!("group refers to unknown finding {id:?}"))?;
                let entry = evidence
                    .findings
                    .get(id)
                    .ok_or_else(|| format!("group member {id:?} has no defensive context"))?;
                Ok::<_, String>((&items[*index], entry))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let context = rows
            .iter()
            .skip(1)
            .fold(rows[0].1.context.clone(), |common, (_, record)| {
                common.shared(&record.context)
            });
        if context.populated() < 2 {
            return Err(format!("group {members:?} needs two shared context fields"));
        }
        let static_max = rows
            .iter()
            .map(|(finding, _)| finding.severity)
            .max()
            .unwrap();
        let maximum = rows
            .iter()
            .map(|(finding, record)| {
                finding
                    .severity
                    .max(record.reviewed_severity.unwrap_or(finding.severity))
            })
            .max()
            .unwrap();
        let size = rows.len() as f64;
        let average = |measure: fn(&Finding) -> f64| {
            rows.iter()
                .map(|(finding, _)| measure(finding))
                .sum::<f64>()
                / size
        };
        let summary = [
            size / 4.0,
            static_max.level(),
            average(|finding| finding.severity.level()),
            context.populated() as f64 / 4.0,
            average(Finding::confidence),
            rows.iter()
                .filter(|(_, record)| record.corroborated)
                .count() as f64
                / size,
        ];
        let affinity = rows
            .iter()
            .enumerate()
            .map(|(i, (_, left))| {
                rows.iter()
                    .enumerate()
                    .map(|(j, (_, right))| {
                        if i == j {
                            0.0
                        } else {
                            left.context.shared(&right.context).populated() as f64 / 4.0
                        }
                    })
                    .collect()
            })
            .collect();
        let features = rows
            .iter()
            .map(|(finding, record)| feature_vector(finding, record))
            .collect();
        candidates.push(CandidateGroup {
            finding_ids: members,
            context,
            features,
            affinity,
            summary,
            reviewed_severity: group.reviewed_severity,
            maximum,
            confirmed: group.combined_impact_confirmed,
            references: group
                .references
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        });
    }
    candidates.sort_unstable_by(|left, right| left.finding_ids.cmp(&right.finding_ids));
    Ok(candidates)
}

fn assessment_tier(
    stock: Tier,
    record: &FindingEvidence,
    probabilities: [f64; 3],
    threshold: f64,
) -> Tier {
    let [keep, promote, demote] = probabilities;
    let reviewed = record.reviewed_severity;
    if promote >= threshold
        && promote > keep
        && promote > demote
        && reviewed.is_none_or(|value| value > stock)
        && (record.affected_scope_confirmed || record.corroborated || reviewed.is_some())
    {
        return stock.promote();
    }
    let severe_has_review = stock < Tier::High
        || record
            .reviewed_severity
            .is_some_and(|reviewed| reviewed < stock);
    if demote >= threshold
        && demote > keep
        && demote > promote
        && severe_has_review
        && record.mitigation_confirmed
        && reviewed.is_none_or(|value| value < stock)
    {
        return stock.demote();
    }
    stock
}

pub fn execute(args: crate::cli::SeverityAssessArgs) -> NyxResult<()> {
    run(
        &args.input,
        args.evidence.as_deref(),
        args.model.as_deref(),
        args.training_family.as_deref(),
        args.threshold,
        args.digest,
    )
}

fn run(
    input: &Path,
    evidence_path: Option<&Path>,
    model_path: Option<&Path>,
    training_family: Option<&str>,
    threshold: f64,
    digest_only: bool,
) -> NyxResult<()> {
    if !threshold.is_finite() || !(0.5..=1.0).contains(&threshold) {
        return Err(NyxError::Msg("threshold must be between 0.5 and 1".into()));
    }
    let scan_bytes = read_bytes(input)?;
    let digest = blake3::hash(&scan_bytes).to_hex().to_string();
    if digest_only {
        println!("{digest}");
        return Ok(());
    }
    let scan: Scan = parse(&scan_bytes, input)?;
    let evidence_path =
        evidence_path.ok_or_else(|| NyxError::Msg("an evidence file is required".into()))?;
    let evidence_bytes = read_bytes(evidence_path)?;
    let mut evidence: Evidence = parse(&evidence_bytes, evidence_path)?;
    if evidence.scan_blake3 != digest {
        return Err(NyxError::Msg(
            "evidence does not match the scan BLAKE3 digest".into(),
        ));
    }
    let ids = checked_evidence(&scan.findings, &mut evidence).map_err(NyxError::Msg)?;
    let groups = groups(&scan.findings, &ids, &evidence).map_err(NyxError::Msg)?;
    let blank = FindingEvidence::default();
    let mut output = io::stdout().lock();
    let result = if let Some(family) = training_family {
        if family.trim().is_empty() {
            return Err(NyxError::Msg("incident family must be nonempty".into()));
        }
        let finding = ids
            .iter()
            .filter_map(|(id, index)| {
                let item = &scan.findings[*index];
                let record = evidence.findings.get(id)?;
                let reviewed = record.reviewed_severity?;
                let label = match reviewed.cmp(&item.severity) {
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Greater => 1,
                    std::cmp::Ordering::Less => 2,
                };
                Some(FindingExample {
                    features: feature_vector(item, record),
                    label,
                })
            })
            .collect();
        let group = groups
            .into_iter()
            .map(|row| {
                let label = row.label();
                GroupExample {
                    members: row.features,
                    affinity: row.affinity,
                    summary: row.summary,
                    label,
                }
            })
            .collect();
        serde_json::to_writer_pretty(
            &mut output,
            &Examples {
                schema_version: 1,
                scan_blake3: digest,
                incident_family: family,
                finding,
                group,
            },
        )
    } else {
        let path = model_path.ok_or_else(|| NyxError::Msg("a neural model is required".into()))?;
        let model_bytes = read_bytes(path)?;
        let model: ReviewModel = parse(&model_bytes, path)?;
        model.validate().map_err(NyxError::Msg)?;
        let findings = ids
            .into_iter()
            .map(|(id, index)| {
                let item = &scan.findings[index];
                let record = evidence.findings.get(&id).unwrap_or(&blank);
                let effective_severity = model
                    .finding(&feature_vector(item, record))
                    .map_or(item.severity, |scores| {
                        assessment_tier(item.severity, record, scores, threshold)
                    });
                let mut references = record.references.clone();
                references.push(item.reference());
                references.sort_unstable();
                references.dedup();
                Assessment {
                    finding_id: id,
                    stock_severity: item.severity,
                    effective_severity,
                    supporting_references: references,
                }
            })
            .collect();
        let critical_groups = groups
            .into_iter()
            .filter(|row| row.label() == 2)
            .map(|row| GroupAssessment {
                model_corroborated: model
                    .group(&row.features, &row.affinity, &row.summary)
                    .is_some_and(|scores| {
                        scores[2] >= threshold && scores[2] > scores[0] && scores[2] > scores[1]
                    }),
                finding_ids: row.finding_ids,
                shared_context: row.context,
                effective_severity: Tier::Critical,
                supporting_references: row.references,
            })
            .collect();
        serde_json::to_writer_pretty(
            &mut output,
            &Assessments {
                schema_version: 1,
                scan_blake3: digest,
                evidence_blake3: blake3::hash(&evidence_bytes).to_hex().to_string(),
                model_blake3: blake3::hash(&model_bytes).to_hex().to_string(),
                score_threshold: threshold,
                findings,
                critical_groups,
            },
        )
    };
    result.map_err(|error| NyxError::Msg(error.to_string()))?;
    writeln!(output)?;
    Ok(())
}
