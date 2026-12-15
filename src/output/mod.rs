//! Finding serialization and output routing.
//!
//! Phase 25 splits the original `output.rs` into a module:
//!
//! - [`sarif`] — SARIF v2.1.0 emission, with chains attached to
//!   `runs[0].properties.chains` (SARIF has no first-class chain
//!   concept).  Re-exported as [`build_sarif`] (unchanged signature)
//!   plus [`build_sarif_with_chains`].
//! - [`json`] — JSON output that includes `findings` and `chains`
//!   top-level arrays plus per-finding `chain_member_of`.
//! - [`severity`] — chain severity calculation.
//!
//! Default-output behaviour for constituent findings is gated on
//! [`crate::utils::config::OutputConfig::show_chain_constituents`].
//! See [`filter_constituents`].

pub mod json;
pub mod sarif;
pub mod severity;

pub use json::build_findings_json;
pub use sarif::{build_sarif, build_sarif_with_chains};

use crate::chain::finding::ChainFinding;
use crate::commands::scan::Diag;
use crate::labels::Cap;
use crate::patterns::FindingCategory;
use std::collections::HashSet;

/// An HTML sink capability identifies XSS flows across all language models.
/// For structural findings, use the specific rule rather than its legacy
/// family token: some rules named `*.xss.*` identify other weaknesses.
fn is_xss_finding(diag: &Diag) -> bool {
    if diag.category != FindingCategory::Security {
        return false;
    }

    if matches!(
        diag.id.as_str(),
        "js.xss.document_write"
            | "js.xss.outer_html"
            | "js.xss.insert_adjacent_html"
            | "js.xss.ejs_unescaped"
            | "ts.xss.document_write"
            | "ts.xss.outer_html"
            | "ts.xss.insert_adjacent_html"
            | "py.xss.make_response_format"
    ) {
        return true;
    }

    diag.evidence.as_ref().is_some_and(|evidence| {
        if evidence.sink_caps & Cap::HTML_ESCAPE.bits() == 0 || diag.id == "cfg-unreachable-sink" {
            return false;
        }
        let sink = evidence.sink.as_ref();
        let path = std::path::Path::new(sink.map_or(&diag.path, |sink| &sink.path));
        let native = matches!(crate::utils::ext::lowercase_ext(path), Some("c" | "cpp"));
        // Generic native buffer writes do not establish an HTML response.
        !native
            || sink
                .and_then(|sink| sink.snippet.as_deref())
                .and_then(|text| text.trim_start().strip_prefix("mg_http_reply"))
                .is_some_and(|tail| tail.is_empty() || tail.trim_start().starts_with('('))
            || evidence.flow_steps.iter().any(|step| {
                matches!(step.kind, crate::evidence::FlowStepKind::Sink)
                    && step.callee.as_deref() == Some("mg_http_reply")
            })
    })
}

/// Apply the `[output] show_chain_constituents` gate.
///
/// When `show_chain_constituents == false`, drop every `Diag` whose
/// `stable_hash` appears as a member of any composed chain.  The
/// chains themselves carry the member list so consumers that want
/// per-constituent context can still reach it through `chains[].members`.
///
/// When `show_chain_constituents == true` (or there are no chains),
/// pass `diags` through verbatim.
pub fn filter_constituents(
    diags: Vec<Diag>,
    chains: &[ChainFinding],
    show_chain_constituents: bool,
) -> Vec<Diag> {
    if show_chain_constituents || chains.is_empty() {
        return diags;
    }
    let member_hashes: HashSet<u64> = chains
        .iter()
        .flat_map(|c| c.members.iter().map(|m| m.stable_hash))
        .filter(|h| *h != 0)
        .collect();
    if member_hashes.is_empty() {
        return diags;
    }
    diags
        .into_iter()
        .filter(|d| !(d.stable_hash != 0 && member_hashes.contains(&d.stable_hash)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::edges::FindingRef;
    use crate::chain::finding::{ChainFinding, ChainSeverity, ChainSink};
    use crate::chain::impact::ImpactCategory;
    use crate::commands::scan::Diag;
    use crate::patterns::{FindingCategory, Severity};
    use crate::surface::SourceLocation;

    #[test]
    fn reports_xss_cwe_in_json_and_sarif_with_stable_rule_ids() {
        use crate::evidence::Evidence;
        use serde_json::json;

        let mut taint = diag(1);
        taint.id = "taint-unsanitised-flow (source 1:1)".into();
        taint.evidence = Some(Evidence {
            sink_caps: Cap::HTML_ESCAPE.bits(),
            ..Evidence::default()
        });
        let mut structural = diag(2);
        structural.id = "js.xss.document_write".into();
        let mut template_injection = diag(3);
        template_injection.id = "py.xss.jinja_from_string".into();
        let mut unrelated = diag(4);
        unrelated.id = taint.id.clone();
        unrelated.evidence = Some(Evidence {
            sink_caps: Cap::SQL_QUERY.bits(),
            ..Evidence::default()
        });
        let mut native_buffer = taint.clone();
        native_buffer.path = "preview.c".into();
        let mut native_response = native_buffer.clone();
        native_response.evidence.as_mut().unwrap().sink = Some(crate::evidence::SpanEvidence {
            path: native_response.path.clone(),
            line: 1,
            col: 1,
            kind: "sink".into(),
            snippet: Some("    mg_http_reply(connection, status, headers, format, body);".into()),
        });
        let diags = [
            taint,
            structural,
            native_response,
            template_injection,
            unrelated,
            native_buffer,
        ];
        let report = build_findings_json(&diags, &[], None);
        let sarif = build_sarif(&diags, std::path::Path::new("."));
        let results = &sarif["runs"][0]["results"];
        for index in 0..3 {
            assert_eq!(report["findings"][index]["cwes"], json!([79]));
            assert_eq!(results[index]["properties"]["cwes"], json!([79]));
        }
        for index in 3..6 {
            assert!(report["findings"][index].get("cwes").is_none());
            assert!(results[index]["properties"].get("cwes").is_none());
        }
        assert_eq!(report["findings"][0]["id"], diags[0].id);
        assert_eq!(results[0]["ruleId"], "taint-unsanitised-flow");
    }

    fn diag(hash: u64) -> Diag {
        Diag {
            path: "a.py".into(),
            line: 1,
            col: 1,
            severity: Severity::High,
            id: "test".into(),
            category: FindingCategory::Security,
            stable_hash: hash,
            ..Diag::default()
        }
    }

    fn chain(member_hash: u64) -> ChainFinding {
        ChainFinding {
            stable_hash: 1,
            members: vec![FindingRef {
                finding_id: "f".into(),
                stable_hash: member_hash,
                location: SourceLocation::new("a.py", 1, 1),
                rule_id: "test".into(),
                cap_bits: 0,
            }],
            sink: ChainSink {
                file: "a.py".into(),
                line: 5,
                col: 1,
                function_name: "sink".into(),
                cap_bits: 0,
            },
            implied_impact: ImpactCategory::Rce,
            severity: ChainSeverity::Critical,
            score: 200.0,
            dynamic_verdict: None,
            reverify_reason: None,
        }
    }

    #[test]
    fn filter_drops_chain_members_when_disabled() {
        let d = diag(42);
        let c = chain(42);
        let out = filter_constituents(vec![d], &[c], false);
        assert!(out.is_empty());
    }

    #[test]
    fn filter_keeps_non_members() {
        let d = diag(99);
        let c = chain(42);
        let out = filter_constituents(vec![d], &[c], false);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn filter_keeps_all_when_enabled() {
        let d = diag(42);
        let c = chain(42);
        let out = filter_constituents(vec![d], &[c], true);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn filter_keeps_all_when_no_chains() {
        let d = diag(42);
        let out = filter_constituents(vec![d], &[], false);
        assert_eq!(out.len(), 1);
    }
}
