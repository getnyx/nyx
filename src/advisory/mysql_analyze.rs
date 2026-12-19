//! MySQL EXPLAIN ANALYZE TREE output. Use iterator timings only, never
//! treat optimizer costs or estimated row counts as measurements.
use super::{Confidence, Diag, diagnostic};
use std::path::Path;

pub(super) const INVALID: &str = "mysql.analyze.invalid_artifact";
pub(super) const SLOW_SCAN: &str = "mysql.analyze.slow_table_scan";

struct Timing {
    last_ms: f64,
    rows: f64,
    loops: u64,
}

fn finite(text: &str) -> Option<f64> {
    let value: f64 = text.parse().ok()?;
    (value.is_finite() && value >= 0.0).then_some(value)
}

fn timing(text: &str) -> Option<Timing> {
    let (_, body) = text.rsplit_once("(actual time=")?;
    let mut fields = body.strip_suffix(')')?.split_ascii_whitespace();
    let (first, last) = fields.next()?.split_once("..")?;
    let last_ms = finite(last)?;
    let rows = finite(fields.next()?.strip_prefix("rows=")?)?;
    // MySQL prints large counts in scientific notation.
    let count = finite(fields.next()?.strip_prefix("loops=")?)?;
    if count.fract() != 0.0 || count > (1u64 << 53) as f64 {
        return None;
    }
    let loops = count as u64;
    if fields.next().is_some() || loops == 0 || finite(first)? > last_ms {
        return None;
    }
    Some(Timing {
        last_ms,
        rows,
        loops,
    })
}

fn invalid(path: &Path) -> Vec<Diag> {
    vec![diagnostic(
        path,
        1,
        1,
        INVALID,
        Confidence::High,
        "Expected saved MySQL EXPLAIN ANALYZE tree output with actual iterator timings.",
    )]
}

// Retain indentation inside mysql's tabular output. Vertical display
// prefixes the first row with EXPLAIN: even when children are unprefixed.
fn tree_line(line: &str) -> &str {
    let text = line.trim_end();
    if let Some(cell) = text.trim_start().strip_prefix('|') {
        let value = cell.strip_suffix('|').unwrap_or(cell);
        return value.strip_prefix(' ').unwrap_or(value).trim_end();
    }
    text.trim_start()
        .strip_prefix("EXPLAIN:")
        .map_or(text, str::trim)
}

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return invalid(path);
    };
    let mut saw_timing = false;
    let mut hits = Vec::new();
    let mut lines = text.lines().enumerate().peekable();
    let mut filter: Option<(usize, Timing)> = None;
    while let Some((line, raw)) = lines.next() {
        let tree = tree_line(raw);
        let trimmed = tree.trim_start();
        let Some(node) = trimmed.strip_prefix("-> ") else {
            continue;
        };
        let indent = tree.len() - trimmed.len();
        let column =
            raw.len() - raw.trim_start().len() + raw.trim_start().find("-> ").unwrap_or(0) + 4;
        // Timing can wrap onto its own line in exported plans.
        let mut group = node.contains("(actual time=").then_some(node);
        while let Some((_, next)) = lines.peek() {
            let part = tree_line(next).trim();
            if !part.starts_with("(cost=") && !part.starts_with("(actual time=") {
                break;
            }
            if part.contains("(actual time=") && group.replace(part).is_some() {
                return invalid(path);
            }
            lines.next();
        }
        let parent_filter = filter.take();
        let Some(group) = group else { continue };
        let Some(actual) = timing(group) else {
            return invalid(path);
        };
        saw_timing = true;
        if node.starts_with("Filter: ") {
            filter = Some((indent, actual));
            continue;
        }
        let Some(subject) = node.strip_prefix("Table scan on ") else {
            continue;
        };
        if subject.starts_with('<') || subject.trim().is_empty() {
            continue;
        }
        let ms = actual.last_ms * actual.loops as f64;
        let rows = actual.rows * actual.loops as f64;
        if !ms.is_finite() || !rows.is_finite() || ms < 100.0 || rows < 10_000.0 {
            continue;
        }
        let runs = if actual.loops == 1 {
            String::new()
        } else {
            format!(" across {} loops", actual.loops)
        };
        let mut diag = diagnostic(
            path,
            line + 1,
            column,
            SLOW_SCAN,
            Confidence::High,
            format!(
                "MySQL spent about {ms:.1} ms{runs} scanning the table and passed about {rows:.0} rows to the next operation."
            ),
        );
        diag.labels.push((
            "Scan time per loop".into(),
            format!("{} ms", actual.last_ms),
        ));
        diag.labels
            .push(("Rows per loop".into(), actual.rows.to_string()));
        diag.labels.push(("Loops".into(), actual.loops.to_string()));
        if let Some((parent_indent, parent)) = parent_filter
            && parent_indent < indent
            && parent.loops == actual.loops
            && parent.rows <= actual.rows
        {
            let percent = 100.0 * parent.rows / actual.rows;
            let share = if percent > 0.0 && percent < 0.01 {
                "<0.01%".to_string()
            } else {
                format!("{percent:.2}%")
            };
            diag.labels.push((
                "Rows passing the filter".into(),
                format!("{:.0} ({share})", parent.rows * parent.loops as f64),
            ));
        }
        diag.labels.push(("Review".into(),"Compare the same query and bindings with EXPLAIN FORMAT=JSON. Check candidate indexes and row estimates before changing the access path.".into()));
        hits.push(diag);
    }
    if saw_timing { hits } else { invalid(path) }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn review(text: &str) -> Vec<Diag> {
        scan(Path::new("orders.mysql-analyze.txt"), text.as_bytes())
    }

    #[test]
    fn combines_only_same_iterator_loops_and_direct_filter() {
        let text = "-> Filter: (private_table.status = 'private_value')  (cost=800 rows=3) (actual time=0.01..2 rows=5 loops=100)\n    -> Table scan on private_table  (cost=600 rows=800) (actual time=0.03..1.5 rows=500 loops=100)\n";
        let hits = review(text);
        assert_eq!(hits.len(), 1);
        assert_eq!((&*hits[0].id, hits[0].line, hits[0].col), (SLOW_SCAN, 2, 8));
        let summary = serde_json::to_string(&hits).unwrap();
        assert!(!summary.contains("private_"));
        assert!(summary.contains("150.0 ms") && summary.contains("1.00%"));
    }

    #[test]
    fn handles_wrapped_tree_without_confusing_other_iterators_or_estimates() {
        let text = "-> Nested loop inner join\n(cost=1.8e+8 rows=24) (actual time=0.12..800 rows=20 loops=1)\n    -> Full index scan on foo (cost=44 rows=13000) (actual time=0.01..250 rows=12000 loops=1)\n    -> Table scan on bar  (cost=54 rows=70)\n(actual time=0.02..1.1e+2 rows=1.2e+4 loops=1)\n";
        let hits = review(text);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].line, 4);
        assert!(
            !hits[0]
                .labels
                .iter()
                .any(|(name, _)| name.contains("filter"))
        );
        for fast in ["rows=50 loops=1", "rows=9000 loops=1"] {
            assert!(review(&text.replace("rows=1.2e+4 loops=1", fast)).is_empty());
        }
        assert!(review(&text.replace("1.1e+2", "99")).is_empty());
        assert!(review(&text.replace("on bar", "on <temporary>")).is_empty());
    }

    #[test]
    fn mysql_display_wrappers_and_scientific_loop_counts() {
        for tree in [
            "EXPLAIN: -> Filter: (x = 1) (actual time=1..160 rows=1 loops=1)\n    -> Table scan on t  (actual time=1..130 rows=500000 loops=1)",
            "| -> Filter: (x = 1) (actual time=1..160 rows=1 loops=1) |\n|     -> Table scan on t  (actual time=1..130 rows=500000 loops=1) |",
        ] {
            let hits = review(tree);
            assert_eq!(hits[0].id, SLOW_SCAN);
            assert!(hits[0].labels.iter().any(|(_, v)| v == "1 (<0.01%)"));
            assert_eq!(
                hits[0].col,
                tree.lines().nth(1).unwrap().find("Table").unwrap() + 1
            );
        }
        let hits =
            review("EXPLAIN: -> Table scan on t  (actual time=0.001..0.002 rows=1 loops=1.2e+6)");
        assert_eq!(hits[0].id, SLOW_SCAN);
        assert!(hits[0].message.as_ref().unwrap().contains("2400.0 ms"));
        let broken = "-> Filter: (x=1) (actual time=1..120 rows=1 loops=1)\n    -> Table scan on t\n(actual time=1..NaN rows=15000 loops=1)";
        assert_eq!(review(broken)[0].id, INVALID);
    }

    #[test]
    fn no_estimate_only_or_invalid_timings() {
        for suffix in [
            "(cost=1000 rows=500000)",
            "(actual time=1..NaN rows=90000 loops=1)",
            "(actual time=100..1 rows=200000 loops=20)",
            "(actual time=10..100 rows=200000 loops=0)",
        ] {
            assert_eq!(
                review(&format!("-> Table scan on t {suffix}"))[0].id,
                INVALID
            );
        }
    }
}
