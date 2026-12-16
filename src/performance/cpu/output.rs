use super::CpuProfile;
use std::fmt::Write;

pub(super) fn time(ns: u64) -> String {
    let (divisor, places, unit) = match ns {
        0..=999 => return format!("{ns} ns"),
        1000..=999_999 => (1_000, 3, "µs"),
        1_000_000..=999_999_999 => (1_000_000, 6, "ms"),
        _ => (1_000_000_000, 9, "s"),
    };
    let value = format!("{}.{:0places$}", ns / divisor, ns % divisor);
    format!(
        "{} {unit}",
        value.trim_end_matches('0').trim_end_matches('.')
    )
}

fn runs(n: usize) -> String {
    format!("{n} {}", if n == 1 { "run" } else { "runs" })
}

pub(crate) fn render_cpu(profiles: &[CpuProfile]) -> String {
    let mut out = String::new();
    for profile in profiles {
        let heading = console::style("Sampled CPU").bold().cyan();
        let _ = writeln!(
            out,
            "{heading}  {}",
            profile.workload.as_ref().unwrap_or(&profile.manifest)
        );
        if let Some(issue) = &profile.issue {
            let _ = writeln!(out, "  {}  {issue}", profile.status);
        }
        if profile.status != "ready" {
            continue;
        }
        let _ = writeln!(
            out,
            "  {} across {} samples in {}  ·  {} unattributed",
            time(profile.total_ns),
            profile.samples,
            runs(profile.runs),
            time(profile.unattributed_ns)
        );
        if profile.unmatched_frames + profile.ambiguous_frames > 0 {
            let _ = writeln!(
                out,
                "  {} unmatched frames  ·  {} ambiguous frames",
                profile.unmatched_frames, profile.ambiguous_frames
            );
        }
        if let Some(comp) = &profile.comparison {
            let value = console::style(if comp.change_percent == 0.0 {
                "0%".into()
            } else {
                format!("{:+}%", comp.change_percent)
            });
            let value = if comp.change_percent < 0.0 {
                value.green()
            } else if comp.change_percent > 0.0 {
                value.red()
            } else {
                value
            };
            let _ = writeln!(
                out,
                "  Mean CPU per run  {} ({}) → {} ({})  {}\n  {}",
                time(comp.before_ns),
                runs(comp.before_runs),
                time(comp.after_ns),
                runs(comp.after_runs),
                value,
                comp.uncertainty
            );
        }
        if !profile.hotspots.is_empty() {
            out.push_str("\n   Rank  Exclusive  Inclusive  Function\n");
        }
        for h in &profile.hotspots {
            let _ = writeln!(
                out,
                "   {:>4}  {:>8.2}%  {:>8.2}%  {}  {}:{}:{}",
                h.rank, h.exclusive_percent, h.inclusive_percent, h.function, h.path, h.line, h.col
            );
            for site in &h.sites {
                let _ = writeln!(
                    out,
                    "                               {}  {}:{}:{}",
                    site.rule_id, site.path, site.line, site.col
                );
            }
            for path in &h.call_paths {
                if path.locations.len() < 2 && !path.truncated {
                    continue;
                }
                let route = path
                    .locations
                    .iter()
                    .map(|f| f.function.as_str())
                    .collect::<Vec<_>>()
                    .join(" → ");
                let _ = writeln!(
                    out,
                    "                    {:>9}  {}{route}",
                    time(path.inclusive_ns),
                    if path.truncated { "… → " } else { "" }
                );
            }
        }
        if profile.omitted_hotspots > 0 {
            let _ = writeln!(out, "  {} more functions", profile.omitted_hotspots);
        }
        out.push('\n');
    }
    out
}
