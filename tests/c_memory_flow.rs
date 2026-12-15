use nyx_scanner::{
    ast::build_cfg_for_file,
    commands::scan::Diag,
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
        ("flow_observe_pointer", RuleKind::Sink),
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

fn tainted_observation_lines(findings: &[Diag]) -> BTreeSet<usize> {
    findings
        .iter()
        .filter(|finding| {
            finding.id.starts_with("taint-")
                && finding
                    .evidence
                    .as_ref()
                    .is_some_and(|evidence| evidence.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
        })
        .map(|finding| finding.line)
        .collect()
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
        let lines = tainted_observation_lines(&findings);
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

static const char *identity(const char *value) {
    return value;
}

static const char *overwritten_argument(const char *sample) {
    const char *values[1];
    values[0] = sample;
    values[0] = "safe";
    const char *result = identity(values[0]);
    return result;
}

void returned(void) {
    const char *input = flow_sample();
    const char *result = selected_element(input);
    flow_observe(result); // returned element
    const char *neighbor = untouched_neighbor(input);
    flow_observe(neighbor); // clean returned neighbor
    const char *argument = overwritten_argument(input);
    flow_observe(argument); // clean argument through identity
}

void initialized(void) {
    const char *sample = flow_sample();
    const char *values[2] = {sample, "safe"};
    flow_observe(values[0]); // sampled initializer
    flow_observe(values[1]); // clean initializer
    values[0] = "safe";
    flow_observe(values[0]); // clean overwritten initializer
}

void copy_cells(void) {
    const char *original[2] = {"safe", "safe"};
    original[0] = flow_sample();
    const char *copy[2] = {original[0], "safe"};
    const char *separate[2] = {original[1] + 0, "safe"};
    copy[1] = flow_sample();
    separate[1] = flow_sample();
    flow_observe(copy[0]);     // copied initializer slot
    flow_observe(copy[1]);     // sampled independent cell
    flow_observe(separate[1]); // sampled cell after complex initialization
    flow_observe(original[1]); // clean in source allocation
}

void adjusted(void) {
    const char *sample = flow_sample();
    int offsets[1] = {0};
    sample += offsets[0];
    flow_observe(sample); // preserved compound target
}

void restarted(int count) {
again: ;
    const char *values[2] = {"safe", "safe"};
    flow_observe(values[1]); // clean after reinitialization
    values[1] = flow_sample();
    if (count-- > 0) goto again;
}

#define OPEN_SAMPLE_BRANCH if (choose) { int
#define CLOSE_SAMPLE_BRANCH } int
void macro_conditional_overwrite(int choose) {
    const char *values[1];
    values[0] = flow_sample();
    OPEN_SAMPLE_BRANCH local;
    values[0] = "safe";
    CLOSE_SAMPLE_BRANCH unused;
    flow_observe(values[0]); // conditional macro overwrite
}
"#;
    let markers = [
        "copied element",
        "dynamic read",
        "one reaching branch",
        "untouched element",
        "unknown write",
        "returned element",
        "sampled initializer",
        "copied initializer slot",
        "sampled independent cell",
        "sampled cell after complex initialization",
        "preserved compound target",
        "conditional macro overwrite",
    ];
    for lang in ["c", "cpp"] {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(format!("array.{lang}")), source).unwrap();
        let findings = scan_no_index(dir.path(), &flow_config(lang)).unwrap();
        let lines = tainted_observation_lines(&findings);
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
    const char **tail = &items[1];
    items[1] = flow_sample();
    flow_observe(*(*alias + 1)); // read through offset
    flow_observe(base[1]);       // read through subscript
    flow_observe(tail[0]);       // read from an interior base
    items[0] = *(*alias + 1);
    flow_observe(items[0]);      // read copied cell
    *(*alias + 1) = "clean";
    flow_observe(items[1]);      // clean after alias overwrite
    *(*alias + 2) = flow_sample();
    flow_observe(items[2]);      // read direct after alias write
    items[0] = "clean";
    flow_observe(items[0]);      // clean overwritten neighboring cell

    const char *scalar = "clean";
    const char **scalar_alias = &scalar;
    scalar = flow_sample();
    items[0] = *scalar_alias;
    flow_observe(items[0]);      // read from scalar alias
}

void variable_offset(int index) {
    const char *items[3];
    const char **tail = &items[1];
    tail[index] = flow_sample();
    flow_observe(items[1]);      // read after unknown offset
}

void flow_observe_pointer(const void *);

void pointer_cells(void) {
    const void *items[2];
    const void **slot = &items[1];
    *slot = flow_sample();
    flow_observe_pointer(items[1]); // read from a void pointer cell
}
"#;
    let expected = [
        line_of(source, "read through offset"),
        line_of(source, "read through subscript"),
        line_of(source, "read from an interior base"),
        line_of(source, "read copied cell"),
        line_of(source, "read direct after alias write"),
        line_of(source, "read from scalar alias"),
        line_of(source, "read after unknown offset"),
        line_of(source, "read from a void pointer cell"),
    ];
    for lang in ["c", "cpp"] {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(format!("offset.{lang}")), source).unwrap();
        let findings = scan_no_index(dir.path(), &flow_config(lang)).unwrap();
        let lines = tainted_observation_lines(&findings);
        assert_eq!(
            lines,
            BTreeSet::from(expected),
            "{lang} findings: {findings:#?}"
        );
    }
}

#[test]
fn whole_record_replacements_refresh_fields_seen_through_an_alias() {
    let source = r#"const char *flow_sample(void);
void flow_observe(const char *);
struct Record { const char *value; };

void inspect(void) {
    struct Record record;
    const char **alias = &record.value;
    const char *sample = flow_sample();
    record.value = "clean";
    record = (struct Record){sample};
    flow_observe(*alias); // sampled aggregate
    record = (struct Record){"clean"};
    flow_observe(*alias); // clean replaced aggregate
}
"#;
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("aggregate.c"), source).unwrap();
    let findings = scan_no_index(dir.path(), &flow_config("c")).unwrap();
    let lines = tainted_observation_lines(&findings);
    assert_eq!(
        lines,
        [line_of(source, "sampled aggregate")].into(),
        "{findings:#?}"
    );
}
