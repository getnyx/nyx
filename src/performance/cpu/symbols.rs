//! Resolve frames using existing pass-1 definitions, never a basename guess.
//! Only source-confirmed names and paths can appear in the exported report.
use super::{Location, safe_text, samples::Frame};
use crate::{commands::scan::Diag, summary::GlobalSummaries};
use std::{collections::HashMap, path::Path};

pub(super) enum Match {
    Missing,
    Ambiguous,
    Unique(usize),
}

struct Definition {
    location: Location,
    end: (u32, u32),
    children: Vec<usize>,
    links: super::SiteKeys,
}
impl Definition {
    fn contains(&self, line: u32, col: Option<u32>) -> bool {
        let start = (self.location.line, self.location.col);
        match col {
            Some(col) => start <= (line, col) && (line, col) < self.end,
            None => start.0 <= line && (line, 1) < self.end,
        }
    }
}

#[derive(Default)]
pub(super) struct Symbols {
    definitions: Vec<Definition>,
    files: HashMap<String, HashMap<String, Vec<usize>>>,
    // Synthetic names can hide another declaration with the same runtime
    // name. Store sorted start lines and the running maximum end line.
    anonymous: HashMap<String, Vec<(u32, u32)>>,
    widths: HashMap<String, Vec<u32>>,
}

pub(super) fn relative(root: &Path, path: &str) -> Option<String> {
    let mut p = Path::new(path);
    if p.is_absolute() {
        p = p.strip_prefix(root).ok()?;
    }
    p.strip_prefix(".")
        .unwrap_or(p)
        .to_str()
        .map(|s| s.replace(std::path::MAIN_SEPARATOR, "/"))
}

fn point(lines: &[usize], offset: u32) -> (u32, u32) {
    let line = lines.partition_point(|&start| start <= offset as usize);
    (line as u32, offset - lines[line - 1] as u32 + 1)
}

impl Symbols {
    pub(super) fn build(
        root: &Path,
        summaries: &GlobalSummaries,
        diags: &[Diag],
        sources: &HashMap<String, Vec<u8>>,
    ) -> Result<Self, &'static str> {
        let mut groups = HashMap::<_, Vec<_>>::new();
        let mut count = 0;
        for (_, s) in summaries.iter() {
            if let Some((start, end)) = s.cpu_span
                && let Some(path) = relative(root, &s.file_path)
                && sources.contains_key(&path)
                && safe_text(&s.name, 256)
            {
                count += 1;
                if count > 262_144 {
                    return Err("Too many function definitions for CPU attribution");
                }
                groups.entry(path).or_default().push((start, end, s));
            }
        }
        let mut symbols = Self::default();
        let mut lines = vec![];
        let mut line_budget = 8_000_000usize;
        for (path, mut defs) in groups {
            let bytes = &sources[&path];
            lines.clear();
            lines.push(0);
            for (i, &byte) in bytes.iter().enumerate() {
                if byte == b'\n' {
                    line_budget = line_budget
                        .checked_sub(1)
                        .ok_or("Too many source lines for CPU attribution")?;
                    lines.push(i + 1);
                }
            }
            symbols.widths.insert(
                path.clone(),
                bytes
                    .split(|&c| c == b'\n')
                    .map(|s| s.strip_suffix(b"\r").unwrap_or(s).len() as u32)
                    .collect(),
            );
            defs.sort_unstable_by_key(|&(a, b, _)| (a, std::cmp::Reverse(b)));
            let mut enclosing = Vec::<(usize, u32)>::new();
            let names = symbols.files.entry(path.clone()).or_default();
            for (start, end, s) in defs {
                if start >= end || end as usize > bytes.len() {
                    return Err("Invalid cached function span");
                }
                let display = if s.container.is_empty() {
                    s.name.clone()
                } else {
                    format!("{}::{}", s.container, s.name)
                };
                if !safe_text(&display, 512) {
                    continue;
                }
                let id = symbols.definitions.len();
                while enclosing.last().is_some_and(|&(_, stop)| start >= stop) {
                    enclosing.pop();
                }
                if let Some(&(parent, stop)) = enclosing.last() {
                    if end > stop {
                        return Err("Inconsistent nested function spans");
                    }
                    symbols.definitions[parent].children.push(id);
                }
                enclosing.push((id, end));
                let (line, col) = point(&lines, start);
                let end = point(&lines, end);
                let synthetic = crate::cfg::is_anon_fn_name(&s.name);
                if synthetic {
                    let spans = symbols.anonymous.entry(path.clone()).or_default();
                    let last = end.0 - u32::from(end.1 == 1);
                    spans.push((line, last.max(spans.last().map_or(0, |v| v.1))));
                } else {
                    names.entry(s.name.clone()).or_default().push(id);
                }
                if !synthetic && display != s.name {
                    names.entry(display.clone()).or_default().push(id);
                    let dotted = display.replace("::", ".");
                    if dotted != display && dotted != s.name {
                        names.entry(dotted).or_default().push(id);
                    }
                }
                symbols.definitions.push(Definition {
                    location: Location {
                        function: display,
                        path: path.clone(),
                        line,
                        col,
                    },
                    end,
                    children: vec![],
                    links: Default::default(),
                });
            }
        }
        symbols.collect_links(root, diags);
        Ok(symbols)
    }

    pub(super) fn location(&self, id: usize) -> &Location {
        &self.definitions[id].location
    }
    pub(super) fn links(&self, id: usize) -> super::SiteKeys {
        self.definitions[id].links.clone()
    }

    pub(super) fn resolve(&self, root: &Path, frame: &Frame) -> Match {
        let (Some(file), Some(line)) = (&frame.file, frame.line) else {
            return Match::Missing;
        };
        let Some(path) = relative(root, file) else {
            return Match::Missing;
        };
        let Some(ids) = self
            .files
            .get(&path)
            .and_then(|names| names.get(&frame.name))
        else {
            return Match::Missing;
        };
        if let Some(col) = frame.col
            && self
                .widths
                .get(&path)
                .and_then(|w| w.get(line as usize - 1))
                .is_none_or(|&width| col > width)
        {
            return Match::Missing;
        }
        if frame.col.is_none()
            && let Some(spans) = self.anonymous.get(&path)
        {
            let i = spans.partition_point(|&(start, _)| start <= line);
            if i != 0 && line <= spans[i - 1].1 {
                return Match::Ambiguous;
            }
        }
        if ids.len() > 512 {
            return Match::Ambiguous;
        }
        let mut candidates = ids.iter().copied().filter(|&id| {
            let d = &self.definitions[id];
            if !d.contains(line, frame.col) {
                return false;
            }
            // A declaration may execute in its parent. Do not charge a
            // parent symbol for a line inside the nested function body.
            let i = d.children.partition_point(|&k| {
                let c = &self.definitions[k].location;
                (c.line, c.col) < (line, frame.col.unwrap_or(1))
            });
            i == 0 || !self.definitions[d.children[i - 1]].contains(line, frame.col)
        });
        match (candidates.next(), candidates.next()) {
            (Some(id), None) => Match::Unique(id),
            (Some(_), Some(_)) => Match::Ambiguous,
            _ => Match::Missing,
        }
    }

    // Link only the innermost enclosing body. Cross-file traces also point
    // to a helper whose exclusive CPU cost can explain the driver's work.
    fn collect_links(&mut self, root: &Path, diags: &[Diag]) {
        let mut sites = HashMap::<_, std::collections::BTreeMap<_, Vec<_>>>::new();
        for d in diags
            .iter()
            .filter(|d| d.id.starts_with("perf.") && !d.finding_id.is_empty())
        {
            if let Some(path) = relative(root, &d.path) {
                sites
                    .entry(path)
                    .or_default()
                    .entry((d.line as u32, d.col as u32))
                    .or_default()
                    .push(d);
            }
            if let Some(work) = d.evidence.as_ref().and_then(|e| e.performance.as_ref()) {
                for f in &work.trace {
                    let Some(path) = relative(root, &f.path) else {
                        continue;
                    };
                    sites
                        .entry(path)
                        .or_default()
                        .entry((f.span.line, f.span.col))
                        .or_default()
                        .push(d);
                }
            }
        }
        // Visit outer ranges first, so nested definitions replace them.
        let mut order: Vec<_> = (0..self.definitions.len()).collect();
        order.sort_unstable_by_key(|&id| {
            let d = &self.definitions[id];
            (d.location.line, d.location.col, std::cmp::Reverse(d.end))
        });
        let mut owner = HashMap::new();
        let mut budget = 1_000_000usize;
        for id in order {
            let d = &self.definitions[id];
            let Some(points) = sites.get(d.location.path.as_str()) else {
                continue;
            };
            for (point, _) in points.range((d.location.line, d.location.col)..d.end) {
                if budget == 0 {
                    return;
                }
                budget -= 1;
                owner.insert((d.location.path.as_str(), *point), id);
            }
        }
        let mut links = Vec::new();
        for ((path, point), id) in owner {
            for site in &sites[path][&point] {
                links.push((id, *site));
            }
        }
        links.sort_unstable_by_key(|(id, d)| (*id, &d.path, &d.finding_id));
        links.dedup_by_key(|(id, d)| (*id, &d.path, &d.finding_id));
        // Share fixed-size candidate keys across workloads. Only visible
        // findings should count towards the final per-hotspot link limit.
        for group in links.chunk_by(|a, b| a.0 == b.0) {
            self.definitions[group[0].0].links = group
                .iter()
                .map(|(_, site)| super::site_key(site))
                .collect();
        }
    }
}

// Computed property names need runtime values, and class field closures
// need not have their own CFG body. A line-only sample could incorrectly
// credit a neighbouring method with the same name. Withhold spans that
// share source lines with these declarations, including enclosing bodies.
// Use the existing tree in pass 1, never reparse a profiled file.
pub(crate) fn exclude_dynamic_methods(
    tree: &tree_sitter::Tree,
    bytes: &[u8],
    summaries: &mut [crate::summary::FuncSummary],
) {
    if summaries.is_empty() {
        return;
    }
    let mut excluded = Vec::<(usize, usize)>::new();
    let mut cursor = tree.walk();
    'walk: loop {
        let node = cursor.node();
        let uncertain = match node.kind() {
            "method_definition" => node.child_by_field_name("name").is_some_and(|name| {
                name.kind() == "computed_property_name"
                        // A literal object key can inherit the variable's
                        // name in the CFG, which is not its runtime symbol.
                        || (matches!(name.kind(), "string" | "number")
                            && node.parent().is_some_and(|p| p.kind() == "object"))
            }),
            "field_definition" | "public_field_definition" => {
                node.child_by_field_name("value").is_some_and(|value| {
                    matches!(
                        value.kind(),
                        "arrow_function"
                            | "function_expression"
                            | "generator_function"
                            | "parenthesized_expression"
                    )
                })
            }
            _ => false,
        };
        if uncertain {
            let start = node.start_position().row;
            let end = node.end_position().row;
            if let Some(last) = excluded.last_mut()
                && start <= last.1
            {
                last.1 = last.1.max(end);
            } else {
                excluded.push((start, end));
            }
        } else if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                break 'walk;
            }
        }
    }
    if excluded.is_empty() {
        return;
    }
    let newlines: Vec<_> = bytes
        .iter()
        .enumerate()
        .filter_map(|(i, &byte)| (byte == b'\n').then_some(i))
        .collect();
    let row = |offset: u32| newlines.partition_point(|&i| i < offset as usize);
    for s in summaries {
        if let Some((start, end)) = s.cpu_span {
            let first = row(start);
            let i = excluded.partition_point(|&(_, last)| last < first);
            if excluded
                .get(i)
                .is_some_and(|&(line, _)| line <= row(end - 1))
            {
                s.cpu_span = None;
            }
        }
    }
}
