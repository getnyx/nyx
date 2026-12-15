use nyx_scanner::{
    ast::build_cfg_for_file,
    labels::Cap,
    scan_no_index,
    utils::{
        Config,
        config::{AnalysisMode, CapName, ConfigLabelRule, RuleKind},
    },
};
use std::{collections::BTreeSet, fs};

const SAMPLE: &str = r#"const char *flow_sample(void);
void flow_observe(const char *value);

static const char *pass_along(const char *value) {
    return value;
}

void collect(void) {
    const char *incoming = flow_sample();
    const char *sample = "initial";
    const char **sample_pointer = &sample;
    const char ***alias = &sample_pointer;
    **alias = incoming;

    const char *values[2];
    values[0] = "neighbor";
    values[1] = sample;
    const char *neighbor = values[0];
    flow_observe(neighbor);

    const char *(*callback)(const char *) = pass_along;
    const char *(*copy)(const char *) = callback;
    const char *tracked = values[1];
    const char *result = copy(tracked);
    flow_observe(result);

    values[1] = "replacement";
    const char *replaced = values[1];
    flow_observe(replaced);
}
"#;

fn line_of(source: &str, fragment: &str) -> usize {
    source
        .lines()
        .position(|line| line.contains(fragment))
        .unwrap()
        + 1
}

fn flow_config(lang: &str) -> Config {
    let mut config = Config::default();
    config.scanner.mode = AnalysisMode::Taint;
    config.scanner.verify = false;
    config
        .analysis
        .languages
        .entry(lang.to_owned())
        .or_default()
        .rules = [
        ("flow_sample", RuleKind::Source),
        ("flow_observe", RuleKind::Sink),
    ]
    .into_iter()
    .map(|(matcher, kind)| ConfigLabelRule {
        matchers: vec![matcher.to_owned()],
        kind,
        cap: CapName::HtmlEscape,
        case_sensitive: true,
    })
    .collect();
    config
}

#[test]
fn tracked_element_keeps_its_value_through_a_copied_callback() {
    for lang in ["c", "cpp"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("collect.{lang}"));
        fs::write(&path, SAMPLE).unwrap();

        let config = flow_config(lang);

        let (cfg, _) = build_cfg_for_file(&path, &config).unwrap().unwrap();
        assert!(
            cfg.function_bodies().iter().any(|body| {
                body.graph.node_weights().any(|node| {
                    node.call.callee.as_deref() == Some("pass_along")
                        && SAMPLE[node.ast.span.0..node.ast.span.1].contains("copy(tracked)")
                })
            }),
            "{lang} did not resolve the call through the copied pointer"
        );

        let findings = scan_no_index(dir.path(), &config).unwrap();
        let lines: BTreeSet<_> = findings
            .iter()
            .filter(|finding| {
                finding.id.starts_with("taint-")
                    && finding
                        .evidence
                        .as_ref()
                        .is_some_and(|evidence| evidence.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
            })
            .map(|finding| finding.line)
            .collect();
        assert_eq!(
            lines,
            BTreeSet::from([line_of(SAMPLE, "flow_observe(result)")]),
            "{lang} findings: {findings:#?}"
        );
        let source_line = findings.iter().find_map(|finding| {
            finding
                .evidence
                .as_ref()?
                .source
                .as_ref()
                .map(|source| source.line as usize)
        });
        assert_eq!(
            source_line,
            Some(line_of(SAMPLE, "incoming = flow_sample()")),
            "{lang}"
        );
    }
}

#[test]
fn exact_array_writes_overwrite_one_cell_and_dynamic_accesses_remain_conservative() {
    let source = r#"const char *flow_sample(void);
void flow_observe(const char *);

void exact(int choose) {
    const char *values[3] = {"first", "second", "third"};
    values[01] = flow_sample();
    values[2] = values[0x1u];
    flow_observe(values[0]); // clean neighboring element
    values[1] = "clean";
    flow_observe(values[1]); // clean overwritten element
    flow_observe(values[2]); // copied element
    flow_observe(values[choose]); // dynamic read
}

void conditional(int choose) {
    const char *values[2];
    values[0] = flow_sample();
    if (choose) {
        values[0] = "clean";
    }
    flow_observe(values[0]); // one reaching branch still tainted
}

void both_branches_overwrite(int choose) {
    const char *values[2];
    values[0] = flow_sample();
    values[1] = flow_sample();
    if (choose) {
        values[0] = "first";
    } else {
        values[0] = "second";
    }
    flow_observe(values[0]); // clean after both overwrites
    flow_observe(values[1]); // untouched element
}

void unknown(int index) {
    const char *values[2] = {"first", "second"};
    values[index] = flow_sample();
    flow_observe(values[0]); // unknown write may hit this element
}

static const char *selected_element(const char *sample) {
    const char *values[2];
    values[0] = "safe";
    values[1] = sample;
    return values[1];
}

static const char *untouched_neighbor(const char *sample) {
    const char *values[2];
    values[0] = "safe";
    values[1] = sample;
    return values[0];
}

void returned(void) {
    const char *input = flow_sample();
    const char *result = selected_element(input);
    flow_observe(result); // returned element
    const char *neighbor = untouched_neighbor(input);
    flow_observe(neighbor); // clean returned neighbor
}
"#;
    let markers = [
        "copied element",
        "dynamic read",
        "one reaching branch",
        "untouched element",
        "unknown write",
        "returned element",
    ];
    for lang in ["c", "cpp"] {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(format!("array.{lang}")), source).unwrap();
        let findings = scan_no_index(dir.path(), &flow_config(lang)).unwrap();
        let lines: BTreeSet<_> = findings
            .iter()
            .filter(|finding| {
                finding.id.starts_with("taint-")
                    && finding
                        .evidence
                        .as_ref()
                        .is_some_and(|evidence| evidence.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
            })
            .map(|finding| finding.line)
            .collect();
        assert_eq!(
            lines,
            markers.map(|marker| line_of(source, marker)).into(),
            "{lang} findings: {findings:#?}"
        );
    }
}

#[test]
fn pointer_offsets_and_direct_accesses_share_array_cells() {
    let source = r#"const char *flow_sample(void);
void flow_observe(const char *);

void inspect(void) {
    const char *items[3];
    const char **base = &items[0];
    const char ***alias = &base;
    items[1] = flow_sample();
    flow_observe(*(*alias + 1)); // read through offset
    *(*alias + 1) = "clean";
    flow_observe(items[1]);      // clean after alias overwrite
    *(*alias + 2) = flow_sample();
    flow_observe(items[2]);      // read direct after alias write
    flow_observe(items[0]);      // clean neighboring cell
}
"#;
    let expected = [
        line_of(source, "read through offset"),
        line_of(source, "read direct after alias write"),
    ];
    for lang in ["c", "cpp"] {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(format!("offset.{lang}")), source).unwrap();
        let findings = scan_no_index(dir.path(), &flow_config(lang)).unwrap();
        let lines: BTreeSet<_> = findings
            .iter()
            .filter(|finding| {
                finding.id.starts_with("taint-")
                    && finding
                        .evidence
                        .as_ref()
                        .is_some_and(|evidence| evidence.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
            })
            .map(|finding| finding.line)
            .collect();
        assert_eq!(
            lines,
            BTreeSet::from(expected),
            "{lang} findings: {findings:#?}"
        );
    }
}
