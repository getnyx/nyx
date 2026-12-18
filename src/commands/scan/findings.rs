//! Process findings for CLI, server and library callers.

use super::{Diag, Location, RollupData, SuppressionStats};
use crate::patterns::{FindingCategory, Severity};
use crate::utils::config::Config;
use std::collections::HashMap;
use std::path::Path;

/// Partition in place, keeping the relative order of both sets of results.
pub fn separate_performance(diags: &mut Vec<Diag>) -> Vec<Diag> {
    if diags.iter().all(Diag::is_automatic_performance) {
        return std::mem::take(diags);
    }
    diags
        .extract_if(.., |d| d.is_automatic_performance())
        .collect()
}

/// Apply inline suppressions, assign confidence, rank, and truncate
/// diagnostics.  Shared by every front end (CLI, `serve`, library API).
pub(crate) fn post_process_diags(diags: &mut Vec<Diag>, cfg: &Config, root: &Path) {
    // Put findings in a fixed order first.  Pass 2 emits them in call-graph
    // batch order, which varies between runs; the tie-breaks below
    // (duplicate-flow survivor, unranked output order, `max_results`
    // truncation) must not depend on it.
    diags.sort_by(canonical_diag_order);

    // 0. Collapse duplicate taint-unsanitised-flow findings at the same
    //    primary location. Runs first so subsequent confidence / ranking
    //    sees a single representative per (sink, rule_base, severity).
    super::deduplicate_taint_flows(diags);

    // Inline `nyx:ignore` directives flag (not drop) the findings they
    // cover, so the server can show them as suppressed and the CLI can
    // decide whether to print them.
    apply_suppressions(diags);

    // Response-splitting is dead on every runtime Nyx models, so a header
    // write only stays High when the header it sets is one whose value is
    // itself dangerous.
    calibrate_header_injection(diags);
    calibrate_prototype_pollution(diags);

    if !cfg.policy.is_empty() {
        apply_policy(
            diags,
            &cfg.policy,
            root,
            time::OffsetDateTime::now_utc().date(),
        );
    }

    // 1. Compute confidence first (needed by ranking).
    for d in diags.iter_mut() {
        if d.confidence.is_none() {
            d.confidence = Some(crate::evidence::compute_confidence(d));
        }
    }
    // Rank only ordinary findings by exposure. Give them priority under
    // max_results even when ranking is disabled. Keep automatic suggestions
    // in canonical file order across all scan entry points.
    if cfg.output.attack_surface_ranking {
        let regular = diags.partition_point(|d| !d.is_automatic_performance());
        crate::rank::rank_diags(&mut diags[..regular]);
    }
    if cfg.advisory.performance == crate::utils::config::PerformanceMode::Full {
        crate::performance::group_by_driver(diags);
    }
    if let Some(max) = cfg.output.max_results {
        diags.truncate(max as usize);
    }
}

// Reapply policy after reading cached diagnostics, before ranking and limits.
fn apply_policy(
    diags: &mut [Diag],
    policy: &crate::utils::config::project::Policy,
    root: &Path,
    today: time::Date,
) {
    let base = if root.is_file() {
        root.parent().unwrap_or(root)
    } else {
        root
    };
    let options = glob::MatchOptions {
        require_literal_separator: true,
        ..glob::MatchOptions::new()
    };
    let overrides: Vec<_> = policy
        .overrides
        .iter()
        .map(|rule| {
            let paths: Vec<_> = rule
                .paths
                .iter()
                .filter_map(|p| glob::Pattern::new(p).ok())
                .collect();
            (paths, &rule.severity)
        })
        .collect();
    for d in diags.iter_mut() {
        let id = crate::suppress::canonical_rule_id(&d.id);
        if let Some(severity) = policy.severity.get(id) {
            d.severity = *severity;
        }
        if !overrides.is_empty()
            && let Ok(path) = Path::new(&d.path).strip_prefix(base)
        {
            for (paths, severity) in &overrides {
                if let Some(level) = severity.get(id)
                    && paths.iter().any(|p| p.matches_path_with(path, options))
                {
                    d.severity = *level;
                }
            }
        }
    }

    // A portable fingerprint can cover two locations with identical evidence.
    // Leave both visible rather than applying an ambiguous exception.
    if policy.exceptions.is_empty() {
        return;
    }
    let triage_root = crate::server::triage_sync::triage_root_for_scan_path(root);
    let mut matches: HashMap<_, _> = policy
        .exceptions
        .iter()
        .filter(|e| e.expiry().is_ok_and(|date| date >= today))
        .map(|e| (e.fingerprint.as_str(), (e, None, 0usize)))
        .collect();
    for (i, d) in diags.iter().enumerate() {
        let fingerprint = crate::server::models::compute_portable_fingerprint(d, &triage_root);
        if let Some((_, idx, count)) = matches.get_mut(fingerprint.as_str()) {
            *idx = Some(i);
            *count += 1;
        }
    }
    for (e, idx, count) in matches.into_values() {
        if let (Some(i), 1) = (idx, count) {
            let d = &mut diags[i];
            d.suppressed = true;
            d.triage_note = format!("{} (expires {})", e.reason, e.expires);
        }
    }
}

/// Header names whose attacker-chosen value is a vulnerability on its own,
/// matched against the sink's source text with case, `-` and `_` removed:
/// `Content-Type` (script served as HTML or SVG), `Location` / redirects
/// (open redirect), `Set-Cookie`, CORS and CSP headers, `Refresh`.
const VALUE_SENSITIVE_HEADER_MARKERS: &[&str] = &[
    "contenttype",
    "mimetype",
    "mediatype",
    "location",
    "redirect",
    "cookie",
    "accesscontrolallow",
    "contentsecuritypolicy",
    "refresh",
    "xaccelredirect",
    "xsendfile",
];

/// Lower-case `taint-header-injection` findings to Medium unless the sink
/// sets a header whose value matters by itself.
///
/// The rule's High tier is about CR/LF response splitting, which the HTTP
/// stacks Nyx models refuse or neutralise: Node's `setHeader` throws on
/// CR/LF, Go's `net/http` rewrites it to spaces, Werkzeug, Starlette/h11,
/// Rack servers, Tomcat and Rust's `http::HeaderValue` reject it, and PHP's
/// `header()` has refused multi-line values since 5.1.2.  What survives is
/// control of a header's value, which is only dangerous for a few headers
/// (see [`VALUE_SENSITIVE_HEADER_MARKERS`]).  When the sink's line can't be
/// read the finding keeps its severity.
fn calibrate_header_injection(diags: &mut [Diag]) {
    let mut sources = SinkSources::default();
    for d in diags.iter_mut() {
        if d.severity != Severity::High || !d.id.starts_with("taint-header-injection") {
            continue;
        }
        let Some((lines, line)) = sources.sink_lines(d) else {
            continue;
        };
        // The sink line plus two more, for a call split over lines.
        let text: String = lines[line - 1..lines.len().min(line + 2)].join(" ");
        if !sink_sets_value_sensitive_header(&text) {
            d.severity = Severity::Medium;
        }
    }
}

/// Lower `taint-prototype-pollution` findings to Medium when the sink is a
/// write that cannot reach `Object.prototype`.
///
/// Polluting the shared prototype takes two computed keys on one path
/// (`obj[a][b] = v` with `a = "__proto__"`), a deep-path setter or merge, or
/// a loop that walks an object by computed keys (`ref = ref[seg]`) before
/// writing.  A single computed write (`cache[id] = v`) can at most replace
/// that one object's own prototype, and a write to a named property
/// (`data.url = v`, `setValue('name', v)`) chooses no key at all.  Calls the
/// line can't classify (`merge(a, b)`, `processNested(target, src)`) and
/// unreadable sources keep their severity.
fn calibrate_prototype_pollution(diags: &mut [Diag]) {
    let mut sources = SinkSources::default();
    for d in diags.iter_mut() {
        if d.severity != Severity::High || !d.id.starts_with("taint-prototype-pollution") {
            continue;
        }
        let Some((lines, line)) = sources.sink_lines(d) else {
            continue;
        };
        let before = &lines[line.saturating_sub(25)..line - 1];
        if !prototype_write_can_reach_shared_prototype(&lines[line - 1], before) {
            d.severity = Severity::Medium;
        }
    }
}

/// Whether the sink line `text` can write through to `Object.prototype`;
/// `before` holds the lines just above it, to spot a key-walking loop.
fn prototype_write_can_reach_shared_prototype(text: &str, before: &[String]) -> bool {
    let text = text.trim();
    let Some(lhs) = assignment_target(text) else {
        // Not an assignment: a call.  Only a call whose key argument is a
        // plain string literal is known to be fixed.
        return !call_with_literal_key(text);
    };
    let Some(open) = lhs.find('[') else {
        // `data.url = v`: a named property.
        return false;
    };
    // Two computed keys on one path: `obj[a][b] = v`, `obj[a].b[c] = v`.
    if lhs[open + 1..].contains('[') {
        return true;
    }
    // One computed key: dangerous only when the object was reached by
    // walking computed keys (`ref = ref[seg]`).
    let object = lhs[..open].trim().trim_start_matches("this.");
    if object.is_empty()
        || !object
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
    {
        return true;
    }
    let walk = format!("{object} = {object}[");
    let walk_optional = format!("{object} = {object}?.[");
    before
        .iter()
        .any(|l| l.contains(&walk) || l.contains(&walk_optional))
}

/// The left-hand side of `text` when it is an assignment statement
/// (`=`, `??=`, `||=`, `&&=`), else `None`.
fn assignment_target(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if b == q && (i == 0 || bytes[i - 1] != b'\\') {
                quote = None;
            }
            continue;
        }
        match b {
            b'\'' | b'"' | b'`' => quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'=' if depth == 0 => {
                let prev = if i > 0 { bytes[i - 1] } else { 0 };
                let next = bytes.get(i + 1).copied().unwrap_or(0);
                if next == b'=' || next == b'>' || matches!(prev, b'=' | b'!' | b'<' | b'>') {
                    return None;
                }
                let lhs = text[..i].trim_end_matches(['?', '|', '&']).trim();
                let lhs = lhs
                    .strip_prefix("const ")
                    .or_else(|| lhs.strip_prefix("let "))
                    .or_else(|| lhs.strip_prefix("var "));
                // A declaration binds a new local, not a property.
                return match lhs {
                    Some(_) => Some(""),
                    None => Some(text[..i].trim_end_matches(['?', '|', '&']).trim()),
                };
            }
            _ => {}
        }
    }
    None
}

/// A call whose first argument is a plain string literal
/// (`setValue('name', v)`, `form.set("title", v)`): the key is fixed.
fn call_with_literal_key(text: &str) -> bool {
    let Some(open) = text.find('(') else {
        return false;
    };
    let arg = text[open + 1..].trim_start();
    let Some(q) = arg.chars().next().filter(|c| matches!(c, '\'' | '"' | '`')) else {
        return false;
    };
    let body = &arg[1..];
    match body.find(q) {
        Some(end) => !(q == '`' && body[..end].contains("${")),
        None => false,
    }
}

/// Source lines of the files findings point at, read once per file.
#[derive(Default)]
struct SinkSources {
    files: HashMap<String, Option<Vec<String>>>,
}

impl SinkSources {
    /// The sink's file as lines, and its 1-based line number (checked to be
    /// in range).  `None` when the file can't be read.
    fn sink_lines(&mut self, d: &Diag) -> Option<(&[String], usize)> {
        let (path, line) = d
            .evidence
            .as_ref()
            .and_then(|e| e.sink.as_ref())
            .map(|s| (s.path.clone(), s.line as usize))
            .unwrap_or_else(|| (d.path.clone(), d.line));
        let lines = self
            .files
            .entry(path.clone())
            .or_insert_with(|| read_finding_file(&path))
            .as_deref()?;
        (line >= 1 && line <= lines.len()).then_some((lines, line))
    }
}

/// Read the file a finding names.  A workspace-package path
/// (`<root>/@scope/pkg::packages/core/x.ts`) names `<root>/packages/core/x.ts`.
fn read_finding_file(path: &str) -> Option<Vec<String>> {
    let read = |p: &str| {
        std::fs::read_to_string(Path::new(p))
            .ok()
            .map(|t| t.lines().map(str::to_owned).collect::<Vec<_>>())
    };
    if let Some(lines) = read(path) {
        return Some(lines);
    }
    let (prefix, rel) = path.rsplit_once("::")?;
    prefix
        .match_indices('/')
        .map(|(i, _)| format!("{}/{rel}", &prefix[..i]))
        .find_map(|candidate| read(&candidate))
}

/// Whether `text` (the source of a header-writing call) names a header whose
/// value is dangerous by itself, or uses a helper that sets one
/// (`res.type(..)`, `res.redirect(..)`, `res.cookie(..)`).
fn sink_sets_value_sensitive_header(text: &str) -> bool {
    let squashed: String = text
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if VALUE_SENSITIVE_HEADER_MARKERS
        .iter()
        .any(|m| squashed.contains(m))
    {
        return true;
    }
    // Express's `res.type(x)` sets Content-Type.
    text.contains(".type(") || sets_header_with_variable_name(text)
}

/// Whether a header-writing call takes its header *name* from a variable
/// (`res.setHeader(key, value)`, `headers[name] = v`).  Such a call can set
/// any header, a value-sensitive one included, so it is not downgraded.  A
/// literal (`'ETag'`) or a dotted constant (`xhttp.AmzChecksumType`) is a
/// fixed name.
fn sets_header_with_variable_name(text: &str) -> bool {
    const OPENERS: &[&str] = &[
        "setHeader(",
        "set_header(",
        "header(",
        "Header(",
        ".set(",
        ".Set(",
        ".add(",
        ".Add(",
        "headers[",
        "Headers[",
    ];
    OPENERS.iter().any(|opener| {
        text.match_indices(opener).any(|(idx, m)| {
            let rest = &text[idx + m.len()..];
            let arg: &str = rest.split([',', ']', ')']).next().unwrap_or("").trim();
            arg.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c == '_')
                && arg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                // `header()` with one argument is PHP's raw header line,
                // whose name is inside the string.
                && rest.trim_start().starts_with(arg)
                && rest[arg.len()..].trim_start().starts_with([',', ']'])
        })
    })
}

/// Total order over findings by location, rule and message, independent of
/// the order the analysis produced them in.
fn canonical_diag_order(a: &Diag, b: &Diag) -> std::cmp::Ordering {
    a.is_automatic_performance()
        .cmp(&b.is_automatic_performance())
        .then_with(|| {
            (&a.path, a.line, a.col, &a.id, a.severity, &a.message)
                .cmp(&(&b.path, b.line, b.col, &b.id, b.severity, &b.message))
        })
}

/// Drop diagnostics whose engine provenance notes indicate the analysis
/// that emitted them was not fully converged in a way that affects this
/// specific finding's credibility.
///
/// A diagnostic is **removed** when its evidence carries any engine
/// note whose [`crate::engine_notes::LossDirection`] is `OverReport`
/// (widening lost validation predicates, so the finding is more likely
/// a false positive) or `Bail` (SSA lowering or parse aborted before
/// producing a trustworthy result).
///
/// A diagnostic is **kept** in all other cases:
///   * no evidence struct, or
///   * evidence with no engine notes, or
///   * only informational notes (e.g. `InlineCacheReused`), or
///   * `UnderReport` notes only (the emitted flow is still real; the
///     result set is just a lower bound).
///
/// Surfaced to users via `--require-converged` / the
/// `config.output.require_converged` setting.  Intended as a strict
/// CI gate where a finding from non-converged analysis is worse than
/// no finding at all.
pub fn retain_converged_findings(diags: &mut Vec<Diag>) {
    use crate::engine_notes::{LossDirection, worst_direction};
    diags.retain(|d| {
        d.evidence
            .as_ref()
            .and_then(|ev| worst_direction(&ev.engine_notes))
            .is_none_or(|dir| {
                matches!(
                    dir,
                    LossDirection::UnderReport | LossDirection::Informational
                )
            })
    });
}

/// Collapse `taint-unsanitised-flow` findings that share the same primary
/// sink line, rule base, severity, **and sink capability bits** into a
/// single finding by keeping the tightest source (closest to the sink in
/// the same function; tiebreak by source line asc, source col asc).
///
/// Rule IDs of the form `taint-unsanitised-flow (source L:C)` share a single
/// base `taint-unsanitised-flow`. The grouping key is column-agnostic ,
/// multiple flows to the same sink line differing only in column or source
/// are collapsed to one. The rule_id preserves the source location, so the
/// kept representative still identifies which flow was reported.
///
/// The grouping key **includes the resolved sink capability bits** so that
/// two different sinks on the same line (e.g. `sink_sql(x); sink_shell(x);`)
/// are not collapsed into one finding, they represent materially different
/// vulnerabilities and must surface independently. Findings with different
/// base rule IDs (e.g. `js.code_exec.eval`) or different severities are
/// left untouched per guardrails.
pub(crate) fn deduplicate_taint_flows(diags: &mut Vec<Diag>) {
    const TAINT_BASE: &str = "taint-unsanitised-flow";

    fn is_taint_flow(id: &str) -> bool {
        id.starts_with(TAINT_BASE)
    }

    fn sink_cap_bits(d: &Diag) -> u32 {
        d.evidence.as_ref().map(|e| e.sink_caps).unwrap_or(0)
    }

    // Group candidates by (path, line, severity, sink_cap_bits). Only
    // `taint-unsanitised-flow` rule IDs participate; findings with other
    // bases (e.g. `js.code_exec.eval`) are left untouched per guardrails.
    let mut groups: HashMap<(String, usize, Severity, u32), Vec<usize>> = HashMap::new();
    for (i, d) in diags.iter().enumerate() {
        if is_taint_flow(&d.id) {
            groups
                .entry((d.path.clone(), d.line, d.severity, sink_cap_bits(d)))
                .or_default()
                .push(i);
        }
    }

    // Score each candidate finding. Lower score = tighter / preferred.
    // (same_function_flag, hop_count, source_distance, source_line, source_col)
    fn score(d: &Diag) -> (u32, u32, usize, u32, u32) {
        let ev = d.evidence.as_ref();
        let src = ev.and_then(|e| e.source.as_ref());
        let src_line = src.map(|s| s.line).unwrap_or(u32::MAX);
        let src_col = src.map(|s| s.col).unwrap_or(u32::MAX);
        // Same-function check: first flow_step (Source) and the step at the
        // sink share an `enclosing_func`. If flow_steps are absent or the
        // function markers are missing, treat as "unknown", worse than a
        // confirmed same-function match but better than a confirmed mismatch.
        let same_function_flag: u32 = ev
            .and_then(|e| {
                let steps = &e.flow_steps;
                if steps.is_empty() {
                    return None;
                }
                let first = &steps[0];
                let last = &steps[steps.len() - 1];
                match (first.function.as_ref(), last.function.as_ref()) {
                    (Some(a), Some(b)) => Some(if a == b { 0u32 } else { 2u32 }),
                    _ => Some(1u32),
                }
            })
            .unwrap_or(1u32);
        let sink_line = d.line as u32;
        let source_distance = if src_line == u32::MAX {
            usize::MAX
        } else {
            (sink_line as i64 - src_line as i64).unsigned_abs() as usize
        };
        let hop_count = ev
            .and_then(|e| e.hop_count)
            .map(|h| h as u32)
            .unwrap_or(u32::MAX);
        (
            same_function_flag,
            hop_count,
            source_distance,
            src_line,
            src_col,
        )
    }

    let mut drop: Vec<usize> = Vec::new();
    for indices in groups.values() {
        if indices.len() <= 1 {
            continue;
        }
        let mut scored: Vec<(usize, _)> = indices.iter().map(|&i| (i, score(&diags[i]))).collect();
        scored.sort_by_key(|a| a.1);
        // Keep scored[0], drop the rest.
        for &(i, _) in scored.iter().skip(1) {
            drop.push(i);
        }
    }

    if drop.is_empty() {
        return;
    }
    drop.sort_unstable();
    drop.dedup();
    // Remove in reverse order to preserve earlier indices.
    for &i in drop.iter().rev() {
        diags.remove(i);
    }
}

/// Rules eligible for rollup grouping (high-frequency, low-signal patterns).
const ROLLUP_RULES: &[&str] = &[
    "rs.quality.unwrap",
    "rs.quality.expect",
    "rs.quality.panic_macro",
];

/// Keep the categories selected for both reporting and CI checks.
pub(super) fn filter_categories(
    diags: &mut Vec<Diag>,
    config: &crate::utils::config::OutputConfig,
) -> usize {
    let before = diags.len();
    if !config.show_all && !config.include_quality {
        diags.retain(|d| {
            d.category != FindingCategory::Quality || crate::advisory::is_domain_rule(&d.id)
        });
    }
    before - diags.len()
}

/// Apply rollup grouping and output budgets to reduce noise.
///
/// Modifies `diags` in place and returns suppression statistics for the footer.
pub(super) fn prioritize(
    diags: &mut Vec<Diag>,
    config: &crate::utils::config::OutputConfig,
    show_instances: Option<&str>,
    quality_dropped: usize,
) -> SuppressionStats {
    let mut stats = SuppressionStats {
        quality_dropped,
        low_budget_dropped: 0,
        max_results_dropped: 0,
        include_quality: config.include_quality,
        show_all: config.show_all,
        max_low: config.max_low,
        max_low_per_file: config.max_low_per_file,
        max_low_per_rule: config.max_low_per_rule,
    };

    if config.show_all {
        if let Some(max) = config.max_results {
            let before = diags.len();
            diags.truncate(max as usize);
            stats.max_results_dropped = before - diags.len();
        }
        return stats;
    }

    // ── 2. Rollup: group high-frequency LOW Quality findings ──────────
    rollup_findings(diags, config, show_instances);

    // ── 3. LOW budgets ────────────────────────────────────────────────
    apply_low_budgets(diags, config, &mut stats);

    // ── 4. Global max_results with severity stability ─────────────────
    if let Some(max) = config.max_results {
        let max = max as usize;
        if diags.len() > max {
            // Partition by severity priority: High first, then Medium, then Low
            let high_count = diags
                .iter()
                .filter(|d| d.severity == Severity::High)
                .count();
            let med_count = diags
                .iter()
                .filter(|d| d.severity == Severity::Medium)
                .count();

            let original_total = diags.len();
            if high_count >= max {
                // Only High fits
                diags.retain(|d| d.severity == Severity::High);
                diags.truncate(max);
            } else if high_count + med_count >= max {
                // High + some Medium
                let med_slots = max - high_count;
                let mut med_seen = 0usize;
                diags.retain(|d| {
                    if d.severity == Severity::High {
                        true
                    } else if d.severity == Severity::Medium && med_seen < med_slots {
                        med_seen += 1;
                        true
                    } else {
                        false
                    }
                });
            } else {
                // High + Medium + some Low
                let low_slots = max - high_count - med_count;
                let mut low_seen = 0usize;
                diags.retain(|d| {
                    if d.severity == Severity::High || d.severity == Severity::Medium {
                        true
                    } else if low_seen < low_slots {
                        low_seen += 1;
                        true
                    } else {
                        false
                    }
                });
            }
            stats.max_results_dropped = original_total - diags.len();
        }
    }

    stats
}

/// Group eligible LOW Quality findings into rollup Diags.
fn rollup_findings(
    diags: &mut Vec<Diag>,
    config: &crate::utils::config::OutputConfig,
    show_instances: Option<&str>,
) {
    // Portable fingerprints identify individual findings.
    if config.fingerprints {
        return;
    }
    // Identify which diags are eligible for rollup
    let mut groups: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (i, d) in diags.iter().enumerate() {
        if d.severity != Severity::Low || super::is_inactive_for_cli(d) {
            continue;
        }
        if d.category != FindingCategory::Quality {
            continue;
        }
        if !ROLLUP_RULES.contains(&d.id.as_str()) {
            continue;
        }
        if show_instances == Some(d.id.as_str()) {
            continue;
        }
        groups
            .entry((d.path.clone(), d.id.clone()))
            .or_default()
            .push(i);
    }

    // Only rollup groups with more than 1 occurrence
    let mut to_remove: Vec<usize> = Vec::new();
    let mut rollups: Vec<Diag> = Vec::new();

    for ((_path, _rule_id), mut indices) in groups {
        if indices.len() <= 1 {
            continue;
        }

        // Sort by (line, col) for deterministic canonical location
        indices.sort_by_key(|&i| (diags[i].line, diags[i].col));

        let canonical_idx = indices[0];
        let total = indices.len();

        // Collect example locations (first N)
        let examples: Vec<Location> = indices
            .iter()
            .take(config.rollup_examples as usize)
            .map(|&i| Location {
                line: diags[i].line,
                col: diags[i].col,
            })
            .collect();

        // Build rollup Diag from canonical
        let canonical = &diags[canonical_idx];
        let rollup_diag = Diag {
            path: canonical.path.clone(),
            line: canonical.line,
            col: canonical.col,
            severity: canonical.severity,
            id: canonical.id.clone(),
            category: canonical.category,
            path_validated: false,
            guard_kind: None,
            message: canonical.message.clone(),
            labels: vec![],
            confidence: canonical.confidence,
            evidence: None,
            rank_score: None,
            rank_reason: None,
            exposure: None,
            suppressed: false,
            suppression: None,
            triage_state: "open".to_string(),
            triage_note: String::new(),
            rollup: Some(RollupData {
                count: total,
                occurrences: examples,
            }),
            finding_id: String::new(),
            alternative_finding_ids: Vec::new(),
            stable_hash: 0,
        };

        rollups.push(rollup_diag);
        to_remove.extend(indices);
    }

    if to_remove.is_empty() {
        return;
    }

    // Remove originals (in reverse order to preserve indices)
    to_remove.sort_unstable();
    to_remove.dedup();
    for &i in to_remove.iter().rev() {
        diags.remove(i);
    }

    // Sort rollups for deterministic output: by (path, id, line)
    rollups.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(a.id.cmp(&b.id))
            .then(a.line.cmp(&b.line))
    });

    // Add rollup diags
    diags.extend(rollups);
}

/// Enforce per-file, per-rule, and total LOW budgets.
fn apply_low_budgets(
    diags: &mut Vec<Diag>,
    config: &crate::utils::config::OutputConfig,
    stats: &mut SuppressionStats,
) {
    let mut per_file: HashMap<String, u32> = HashMap::new();
    let mut per_rule: HashMap<String, u32> = HashMap::new();
    let mut total_low: u32 = 0;

    let before = diags.len();
    diags.retain(|d| {
        // Showing an ignored site must not evict an active finding or
        // change --fail-on. Coverage warnings also sit outside LOW budgets.
        if d.severity != Severity::Low
            || super::is_inactive_for_cli(d)
            || d.id == crate::advisory::ARTIFACT_SIZE_LIMIT
        {
            return true;
        }

        // Check per-file budget
        let file_count = per_file.entry(d.path.clone()).or_insert(0);
        if *file_count >= config.max_low_per_file {
            return false;
        }

        // Check per-rule budget
        let rule_count = per_rule.entry(d.id.clone()).or_insert(0);
        if *rule_count >= config.max_low_per_rule {
            return false;
        }

        // Check total budget
        if total_low >= config.max_low {
            return false;
        }

        *file_count += 1;
        *rule_count += 1;
        total_low += 1;
        true
    });
    stats.low_budget_dropped = before - diags.len();
}

//  Inline suppression application

/// Apply inline `nyx:ignore` / `nyx:ignore-next-line` suppressions to `diags`.
///
/// For each unique file path in the diagnostics, the source file is read once,
/// suppression directives are parsed, and matching findings are marked as
/// suppressed.
fn apply_suppressions(diags: &mut [Diag]) {
    // Group diag indices by path (clone path strings to avoid borrowing diags).
    let mut by_path: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, d) in diags.iter().enumerate() {
        // A file rejected by the size limit must stay unread.
        if d.id == crate::advisory::ARTIFACT_SIZE_LIMIT {
            continue;
        }
        by_path.entry(d.path.clone()).or_default().push(i);
    }

    for (path, indices) in &by_path {
        let Ok(source) = std::fs::read_to_string(path) else {
            continue;
        };
        let file_path = Path::new(path.as_str());
        let source_rules = crate::suppress::parse_inline_suppressions(file_path, &source);
        let docker_rules = std::cell::OnceCell::new();
        let yaml_rules = std::cell::OnceCell::new();
        // Workflows, Kubernetes manifests and Compose files.
        let yaml = file_path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"));
        for &i in indices {
            let id = diags[i].id.as_str();
            let domain = crate::advisory::is_domain_rule(id);
            let index = if domain && id.starts_with("docker.") {
                docker_rules.get_or_init(|| crate::suppress::docker_inline_suppressions(&source))
            } else if domain && yaml {
                yaml_rules.get_or_init(|| crate::suppress::yaml_inline_suppressions(&source))
            } else {
                &source_rules
            };
            if let Some(meta) = index.check(diags[i].line, &diags[i].id) {
                diags[i].suppressed = true;
                diags[i].suppression = Some(meta);
            }
        }
    }
}

#[cfg(test)]
mod prototype_pollution_calibration_tests {
    use super::prototype_write_can_reach_shared_prototype as reaches;

    fn walk(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|l| l.to_string()).collect()
    }

    #[test]
    fn writes_that_can_pollute_keep_their_severity() {
        assert!(reaches("target[key][prop] = value;", &[]));
        assert!(reaches(
            "acc[curr][\"__args\"] = variables[combinedPath]",
            &[]
        ));
        assert!(reaches("merge(target, req.body);", &[]));
        assert!(reaches("_.set(obj, req.query.path, value);", &[]));
        assert!(reaches("setValue(`members.${index}.userId`, userId);", &[]));
        assert!(reaches(
            "currentRef[segment] = true",
            &walk(&[
                "for (const segment of path) {",
                "  currentRef = currentRef[segment] ??= {}"
            ])
        ));
    }

    #[test]
    fn single_key_and_named_writes_cannot_pollute() {
        assert!(!reaches("topLevelArgs[key] = variables[key]", &[]));
        assert!(!reaches("postCache[pid] = postData;", &[]));
        assert!(!reaches("counters[route] = counters[route] || 0;", &[]));
        assert!(!reaches("data.allCategoriesUrl = baseUrl + q;", &[]));
        assert!(!reaches("setValue('name', updatedIntegration.name);", &[]));
        assert!(!reaches("const flattened = flattenErrors(errors);", &[]));
    }
}

#[cfg(test)]
mod header_injection_calibration_tests {
    use super::sink_sets_value_sensitive_header as sensitive;

    #[test]
    fn value_sensitive_headers_keep_their_severity() {
        for line in [
            "res.setHeader('Content-Type', mediaType);",
            "w.Header().Set(xhttp.ContentType, v)",
            "response.headers['Location'] = next_url",
            "res.setHeader(key, value);",
            "for name, v in items: response.headers[name] = v",
            "res.set('Access-Control-Allow-Origin', origin)",
            "header('Set-Cookie: ' . $value);",
            "res.type(ext)",
            "return redirect(target)",
        ] {
            assert!(sensitive(line), "{line}");
        }
    }

    #[test]
    fn other_headers_are_not_value_sensitive() {
        for line in [
            "w.Header().Set(xhttp.AmzChecksumType, v)",
            "writeResponse(w, err.HTTPStatusCode, encodedErrorResponse, mimeXML)",
            "res.setHeader('X-Request-Id', id)",
            "response.headers['ETag'] = etag",
            "header($line);",
            "w.Header().Set(xhttp.AmzRequestID, id)",
        ] {
            assert!(!sensitive(line), "{line}");
        }
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;
    use crate::server::models::compute_portable_fingerprint;
    use crate::utils::config::project::{Exception, Policy};
    use time::macros::date;

    fn example(root: &Path, path: &str) -> Diag {
        Diag {
            path: root.join(path).to_string_lossy().into_owned(),
            id: "example (context)".into(),
            ..Diag::default()
        }
    }

    #[test]
    fn severity_is_scoped_to_a_rule_and_later_paths_take_precedence() {
        let root = Path::new("project");
        let policy: Policy = toml::from_str(
            r#"
            [severity]
            example = "High"
            [[overrides]]
            paths = ["assets/**"]
            severity = {example = "Medium"}
            [[overrides]]
            paths = ["assets/*.txt"]
            severity = {example = "Low"}
        "#,
        )
        .unwrap();
        let mut diags = [
            "readme.txt",
            "assets/sub/a.txt",
            "assets/a.txt",
            "other.txt",
        ]
        .map(|p| example(root, p));
        diags[3].id = "other".into();
        apply_policy(&mut diags, &policy, root, date!(2027 - 01 - 01));
        assert_eq!(
            diags.map(|d| d.severity),
            [
                Severity::High,
                Severity::Medium,
                Severity::Low,
                Severity::Low
            ]
        );
    }

    #[test]
    fn exceptions_are_portable_inclusive_and_skip_ambiguous_fingerprints() {
        let original = Path::new("original");
        let root = Path::new("checkout");
        let fingerprint = compute_portable_fingerprint(&example(original, "a.txt"), original);
        let policy = Policy {
            exceptions: vec![Exception {
                fingerprint,
                reason: "Temporary fixture".into(),
                expires: "2027-02-01".into(),
            }],
            ..Policy::default()
        };
        let raw = example(root, "a.txt");
        let mut diags = [raw.clone(), example(root, "b.txt")];
        apply_policy(&mut diags, &policy, root, date!(2027 - 02 - 01));
        assert!(super::super::is_inactive_for_cli(&diags[0]));
        assert_eq!(
            diags[0].triage_note,
            "Temporary fixture (expires 2027-02-01)"
        );
        assert!(!diags[1].suppressed);

        let mut expired = [raw.clone()];
        apply_policy(&mut expired, &policy, root, date!(2027 - 02 - 02));
        assert!(!expired[0].suppressed);
        let mut pair = [raw.clone(), raw];
        pair[1].line = 100;
        apply_policy(&mut pair, &policy, root, date!(2027 - 01 - 31));
        assert!(pair.iter().all(|d| !d.suppressed));
    }

    #[test]
    fn policy_edits_reuse_cached_results_and_budget_changes_invalidate_them() {
        let mut cfg = Config::default();
        let original = cfg.analysis_cache_key();
        cfg.policy.severity.insert("example".into(), Severity::High);
        assert_eq!(cfg.analysis_cache_key(), original);
        cfg.analysis.engine.max_worklist_iterations = 500;
        assert_ne!(cfg.analysis_cache_key(), original);
    }
}
