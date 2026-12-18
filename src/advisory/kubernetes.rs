//! Manifest-only Kubernetes checks for built-in workloads.

use super::{Confidence, Diag, diagnostic};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;
use yaml_rust2::Yaml;
use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::{Marker, TScalarStyle};

const ZERO_ROLLOUT_BUDGET: &str = "kubernetes.deployment.zero_rollout_budget";
const INVALID_PROGRESS_DEADLINE: &str = "kubernetes.deployment.invalid_progress_deadline";
const SELECTOR_MISMATCH: &str = "kubernetes.workload.selector_mismatch";
const CRONJOB_MANUAL_SELECTOR: &str = "kubernetes.cronjob.manual_selector";
const MISSING_READINESS_PROBE: &str = "kubernetes.workload.missing_readiness_probe";
const REQUEST_EXCEEDS_LIMIT: &str = "kubernetes.resources.request_exceeds_limit";

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    let Ok(source) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    let mut parser = Parser::new_from_str(source);
    let mut review = Review {
        path,
        findings: Vec::new(),
    };
    // Consume complete YAML documents so separators inside scalar values cannot
    // change which object a field is associated with.
    while let Ok((event, _)) = parser.next_token() {
        if event == Event::StreamEnd {
            break;
        }
        if event != Event::DocumentStart {
            continue;
        }
        let Some(root) = Node::read(&mut parser, 0) else {
            break;
        };
        if !matches!(parser.next_token(), Ok((Event::DocumentEnd, _))) {
            break;
        }
        review.manifest(&root);
    }
    review
        .findings
        .sort_by(|a, b| (a.line, a.col, &a.id).cmp(&(b.line, b.col, &b.id)));
    review.findings
}

struct Node {
    at: Marker,
    value: Value,
    supported: bool,
}

enum Value {
    Scalar(String, TScalarStyle),
    Map(BTreeMap<String, Node>),
    Sequence(Vec<Node>),
    Unknown,
}

impl Node {
    fn read(parser: &mut Parser<impl Iterator<Item = char>>, depth: usize) -> Option<Self> {
        let (event, at) = parser.next_token().ok()?;
        // Consume deeper nodes without recursion so later items remain available.
        if depth > 64 {
            if matches!(event, Event::MappingStart(..) | Event::SequenceStart(..)) {
                let mut nesting = 1;
                while nesting > 0 {
                    match parser.next_token().ok()?.0 {
                        Event::MappingStart(..) | Event::SequenceStart(..) => nesting += 1,
                        Event::MappingEnd | Event::SequenceEnd => nesting -= 1,
                        Event::Scalar(..) | Event::Alias(_) => {}
                        _ => return None,
                    }
                }
            }
            return Some(Self {
                at,
                value: Value::Unknown,
                supported: false,
            });
        }
        let (value, supported) = match event {
            Event::Scalar(text, style, _, tag) => {
                let supported = tag.is_none() && !text.contains("{{");
                (Value::Scalar(text, style), supported)
            }
            Event::MappingStart(_, tag) => {
                let mut supported = tag.is_none();
                let mut fields = BTreeMap::new();
                while !matches!(parser.peek().ok()?, (Event::MappingEnd, _)) {
                    let key = Self::read(parser, depth + 1)?;
                    let child = Self::read(parser, depth + 1)?;
                    supported &= key.supported;
                    if let Value::Scalar(text, _) = key.value {
                        supported &= text != "<<";
                        supported &= fields.insert(text, child).is_none();
                    } else {
                        supported = false;
                    }
                }
                parser.next_token().ok()?;
                (Value::Map(fields), supported)
            }
            Event::SequenceStart(_, tag) => {
                let mut items = Vec::new();
                while !matches!(parser.peek().ok()?, (Event::SequenceEnd, _)) {
                    items.push(Self::read(parser, depth + 1)?);
                }
                parser.next_token().ok()?;
                (Value::Sequence(items), tag.is_none())
            }
            Event::Alias(_) => (Value::Unknown, false),
            _ => return None,
        };
        Some(Self {
            value,
            at,
            supported,
        })
    }

    fn supported_tree(&self) -> bool {
        self.supported
            && match &self.value {
                Value::Map(fields) => fields.values().all(Self::supported_tree),
                Value::Sequence(items) => items.iter().all(Self::supported_tree),
                _ => true,
            }
    }

    fn map(&self) -> Option<&BTreeMap<String, Self>> {
        match &self.value {
            Value::Map(fields) => Some(fields),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&Self> {
        self.map()?.get(key)
    }

    fn at_path(&self, keys: &[&str]) -> Option<&Self> {
        keys.iter().try_fold(self, |node, key| node.get(key))
    }

    fn items(&self) -> &[Self] {
        match &self.value {
            Value::Sequence(items) => items,
            _ => &[],
        }
    }

    fn string(&self) -> Option<&str> {
        let Value::Scalar(text, style) = &self.value else {
            return None;
        };
        if *style == TScalarStyle::Plain && !matches!(Yaml::from_str(text), Yaml::String(_)) {
            return None;
        }
        Some(text)
    }

    fn label_value(&self) -> Option<&str> {
        // Kubernetes decodes null entries in string maps and slices as empty strings.
        if self.is_null() {
            Some("")
        } else {
            self.string()
        }
    }

    fn integer(&self) -> Option<u32> {
        let Value::Scalar(text, TScalarStyle::Plain) = &self.value else {
            return None;
        };
        match yaml_number(text)? {
            YamlNumber::Integer(number) => i32::try_from(number).ok().map(|number| number as u32),
            // Go's JSON encoder writes whole floats in this range as integers.
            YamlNumber::Float { number, .. } => (number.fract() == 0.0
                && (0.0..=f64::from(i32::MAX)).contains(&number))
            .then_some(number as u32),
        }
    }

    fn boolean(&self) -> Option<bool> {
        let Value::Scalar(text, TScalarStyle::Plain) = &self.value else {
            return None;
        };
        match text.to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" | "y" => Some(true),
            "false" | "no" | "off" | "n" => Some(false),
            _ => None,
        }
    }

    fn is_null(&self) -> bool {
        matches!(&self.value, Value::Scalar(text, TScalarStyle::Plain)
            if matches!(text.as_str(), "" | "~" | "null" | "Null" | "NULL"))
    }

    fn quantity_millis(&self) -> Option<i128> {
        const NANOS_PER_MILLI: i128 = 1_000_000;
        let Value::Scalar(text, style) = &self.value else {
            return None;
        };
        let number = if *style == TScalarStyle::Plain {
            yaml_number(text)
        } else {
            None
        };
        let nanos = match number {
            Some(YamlNumber::Integer(number)) => i128::from(number) * 1_000_000_000,
            Some(YamlNumber::Float { number, spelling }) => {
                let nanos = quantity(&spelling)?;
                // Keep decimal quantity precision when it survives YAML decoding.
                (quantity(&number.to_string()) == Some(nanos)).then_some(nanos)?
            }
            None => quantity(text)?,
        };
        // Kubernetes defaults resource lists by rounding up to milli units
        // before comparing requests with limits.
        Some((nanos + NANOS_PER_MILLI - 1) / NANOS_PER_MILLI)
    }
}

enum YamlNumber<'a> {
    Integer(i64),
    Float { number: f64, spelling: Cow<'a, str> },
}

fn yaml_number(text: &str) -> Option<YamlNumber<'_>> {
    if !matches!(
        text.as_bytes().first(),
        Some(b'0'..=b'9' | b'+' | b'-' | b'.')
    ) {
        return None;
    }
    // Kubernetes' YAML decoder resolves integers with Go's base-zero rules.
    let text = if text.contains('_') {
        // Leading-dot floats go straight to Go's float parser, which permits
        // separators only between digits.
        if text.starts_with('.')
            && (text.ends_with('_')
                || text.as_bytes().windows(3).any(|window| {
                    window[1] == b'_' && !(window[0].is_ascii_digit() && window[2].is_ascii_digit())
                }))
        {
            return None;
        }
        Cow::Owned(text.replace('_', ""))
    } else {
        Cow::Borrowed(text)
    };
    let (negative, unsigned) = match text.as_bytes() {
        [b'+', ..] => (false, &text[1..]),
        [b'-', ..] => (true, &text[1..]),
        _ => (false, text.as_ref()),
    };
    let (radix, digits) = match unsigned.as_bytes() {
        [b'0', b'x' | b'X', ..] => (16, &unsigned[2..]),
        [b'0', b'o' | b'O', ..] => (8, &unsigned[2..]),
        [b'0', b'b' | b'B', ..] => (2, &unsigned[2..]),
        [b'0', ..] => (8, unsigned),
        _ => (10, unsigned),
    };
    if digits.starts_with(['+', '-']) {
        return None;
    }
    if let Ok(number) = i64::from_str_radix(digits, radix) {
        return (!negative || number == 0).then_some(YamlNumber::Integer(number));
    }

    let number = text.parse::<f64>().ok()?;
    Some(YamlNumber::Float {
        number,
        spelling: text,
    })
}

struct Review<'a> {
    path: &'a Path,
    findings: Vec<Diag>,
}

impl Review<'_> {
    fn report(&mut self, at: Marker, id: &str, confidence: Confidence, message: impl Into<String>) {
        self.findings.push(diagnostic(
            self.path,
            at.line(),
            at.col() + 1,
            id,
            confidence,
            message,
        ));
    }

    fn manifest(&mut self, root: &Node) {
        if !root.supported {
            return;
        }
        let Some(api) = root
            .get("apiVersion")
            .filter(|node| node.supported)
            .and_then(Node::string)
        else {
            return;
        };
        let Some(kind) = root
            .get("kind")
            .filter(|node| node.supported)
            .and_then(Node::string)
        else {
            return;
        };
        if (api, kind) == ("v1", "List") {
            if let Some(items) = root.get("items").filter(|node| node.supported) {
                for item in items.items() {
                    self.manifest(item);
                }
            }
            return;
        }
        if let Some(item_kind) = kind.strip_suffix("List") {
            if let Some(items) = root.get("items").filter(|node| node.supported) {
                for item in items.items() {
                    // Typed API collections may omit type metadata on individual items.
                    if item
                        .get("apiVersion")
                        .is_none_or(|node| node.string() == Some(api))
                        && item
                            .get("kind")
                            .is_none_or(|node| node.string() == Some(item_kind))
                    {
                        self.workload(item, api, item_kind);
                    }
                }
            }
            return;
        }
        self.workload(root, api, kind);
    }

    fn workload(&mut self, root: &Node, api: &str, kind: &str) {
        if !root.supported_tree() {
            return;
        }
        let Some(spec) = root.get("spec") else {
            return;
        };
        let (pod, readiness) = match (api, kind) {
            ("v1", "Pod") => {
                let long_running = spec.get("restartPolicy").is_none_or(|node| {
                    node.is_null() || matches!(node.string(), Some("" | "Always"))
                });
                (Some(spec), long_running)
            }
            ("apps/v1", "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet") => {
                self.selector(spec, true);
                if kind == "Deployment" {
                    self.deployment(spec);
                }
                (spec.at_path(&["template", "spec"]), true)
            }
            ("v1", "ReplicationController") => {
                self.selector(spec, false);
                (spec.at_path(&["template", "spec"]), true)
            }
            ("batch/v1", "Job") => {
                if spec.get("manualSelector").and_then(Node::boolean) == Some(true) {
                    self.selector(spec, true);
                }
                (spec.at_path(&["template", "spec"]), false)
            }
            ("batch/v1", "CronJob") => {
                let Some(job) = spec.at_path(&["jobTemplate", "spec"]) else {
                    return;
                };
                let selector = job.get("selector").filter(|node| node.map().is_some());
                let manual = job
                    .get("manualSelector")
                    .filter(|node| node.boolean() == Some(true));
                if let Some(field) = selector.or(manual) {
                    self.report(
                        field.at,
                        CRONJOB_MANUAL_SELECTOR,
                        Confidence::High,
                        "CronJob job templates cannot specify a manual selector. Kubernetes generates a selector for each scheduled Job.",
                    );
                }
                (job.at_path(&["template", "spec"]), false)
            }
            _ => return,
        };
        let Some(pod) = pod else {
            return;
        };
        if let Some(resources) = pod.get("resources") {
            self.resources(resources, "Pod", &["cpu", "memory"]);
        }
        for field in ["containers", "initContainers"] {
            if let Some(containers) = pod.get(field) {
                for container in containers.items() {
                    let long_running = field == "containers"
                        || container.get("restartPolicy").and_then(Node::string) == Some("Always");
                    self.container(container, readiness && long_running);
                }
            }
        }
    }

    fn deployment(&mut self, spec: &Node) {
        let min_ready = spec.get("minReadySeconds").filter(|node| !node.is_null());
        let deadline = spec
            .get("progressDeadlineSeconds")
            .filter(|node| !node.is_null());
        let ready_seconds = min_ready.map_or(Some(0), Node::integer);
        let deadline_seconds = deadline.map_or(Some(600), Node::integer);
        if let (Some(ready), Some(deadline_seconds)) = (ready_seconds, deadline_seconds)
            && deadline_seconds <= ready
            && let Some(field) = deadline.or(min_ready)
        {
            self.report(
                field.at,
                INVALID_PROGRESS_DEADLINE,
                Confidence::High,
                "Deployment progressDeadlineSeconds must exceed minReadySeconds.",
            );
        }

        let Some(strategy) = spec.get("strategy") else {
            return;
        };
        if strategy.get("type").is_some_and(|node| {
            !node.is_null() && !matches!(node.string(), Some("" | "RollingUpdate"))
        }) {
            return;
        }
        let Some(rolling) = strategy.get("rollingUpdate") else {
            return;
        };
        if let (Some(unavailable), Some(surge)) =
            (rolling.get("maxUnavailable"), rolling.get("maxSurge"))
            && zero_rollout_value(unavailable)
            && zero_rollout_value(surge)
        {
            self.report(
                unavailable.at,
                ZERO_ROLLOUT_BUDGET,
                Confidence::High,
                "Deployment rollingUpdate sets maxUnavailable and maxSurge to zero. Kubernetes requires a nonzero value for at least one.",
            );
        }
    }

    fn selector(&mut self, spec: &Node, set_based: bool) {
        let Some(selector) = spec.get("selector") else {
            return;
        };
        let Some(template) = spec.get("template").filter(|node| node.map().is_some()) else {
            return;
        };
        let metadata = template.get("metadata");
        if metadata.is_some_and(|node| !node.is_null() && node.map().is_none()) {
            return;
        }
        let labels = metadata.and_then(|node| node.get("labels"));
        if labels.is_some_and(|node| !node.is_null() && node.map().is_none()) {
            return;
        }
        let (match_labels, expressions) = if set_based {
            (
                selector.get("matchLabels"),
                selector.get("matchExpressions"),
            )
        } else {
            (Some(selector), None)
        };
        let mismatch = match_labels
            .and_then(Node::map)
            .into_iter()
            .flatten()
            .find_map(|(key, value)| {
                let expected = value.label_value()?;
                let differs = match labels.and_then(|labels| labels.get(key)) {
                    Some(actual) => actual
                        .label_value()
                        .is_some_and(|actual| actual != expected),
                    None => true,
                };
                differs.then_some(value)
            });
        let mismatch = mismatch.or_else(|| {
            expressions?
                .items()
                .iter()
                .find_map(|expression| expression_mismatch(expression, labels))
        });
        if let Some(field) = mismatch {
            self.report(
                field.at,
                SELECTOR_MISMATCH,
                Confidence::High,
                "Workload selector does not match its Pod template labels. Kubernetes rejects this configuration.",
            );
        }
    }

    fn container(&mut self, container: &Node, readiness: bool) {
        if readiness
            && container.get("readinessProbe").is_none_or(Node::is_null)
            && let Some(ports) = container.get("ports")
            && ports.items().iter().any(|port| {
                port.get("containerPort")
                    .and_then(Node::integer)
                    .is_some_and(|number| (1..=65535).contains(&number))
            })
        {
            self.report(
                ports.at,
                MISSING_READINESS_PROBE,
                Confidence::Medium,
                "A long-running container declares a port without a readiness probe. Kubernetes can mark it ready before it can accept traffic.",
            );
        }
        if let Some(resources) = container.get("resources") {
            self.resources(
                resources,
                "Container",
                &["cpu", "memory", "ephemeral-storage"],
            );
        }
    }

    fn resources(&mut self, resources: &Node, subject: &str, supported: &[&str]) {
        let (Some(requests), Some(limits)) = (resources.get("requests"), resources.get("limits"))
        else {
            return;
        };
        for resource in supported {
            if let (Some(request), Some(limit)) = (requests.get(resource), limits.get(resource))
                && let (Some(request_millis), Some(limit_millis)) =
                    (request.quantity_millis(), limit.quantity_millis())
                && request_millis > limit_millis
            {
                self.report(
                    request.at,
                    REQUEST_EXCEEDS_LIMIT,
                    Confidence::High,
                    format!(
                        "{subject} {resource} request exceeds its limit. Kubernetes rejects this configuration."
                    ),
                );
            }
        }
    }
}

fn expression_mismatch<'a>(expression: &'a Node, labels: Option<&Node>) -> Option<&'a Node> {
    let key = expression.get("key")?;
    let key_name = key.string()?;
    let label = labels.and_then(|labels| labels.get(key_name));
    let operator = expression.get("operator")?.string()?;
    let values = match expression.get("values").filter(|node| !node.is_null()) {
        None => &[][..],
        Some(Node {
            value: Value::Sequence(values),
            ..
        }) => values.as_slice(),
        _ => return None,
    };
    let mismatch = match operator {
        "Exists" if values.is_empty() => label.is_none(),
        "DoesNotExist" if values.is_empty() => label.is_some(),
        "In" | "NotIn" if !values.is_empty() => {
            let label = match label {
                Some(value) => Some(value.label_value()?),
                None => None,
            };
            let mut included = false;
            for value in values {
                included |= label == Some(value.label_value()?);
            }
            (operator == "In") != included
        }
        _ => return None,
    };
    mismatch.then_some(key)
}

fn zero_rollout_value(value: &Node) -> bool {
    value.integer() == Some(0)
        || value
            .string()
            .and_then(|text| text.strip_suffix('%'))
            .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|digit| digit == b'0'))
}

/// Parse supported resource.Quantity values at Kubernetes' nanounit precision.
fn quantity(text: &str) -> Option<i128> {
    const MAX: i128 = (i64::MAX as i128) * 1_000_000_000;
    let value = text.strip_prefix(['+', '-']).unwrap_or(text);
    let suffix_start = value
        .find(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
        .unwrap_or(value.len());
    let (number, suffix) = value.split_at(suffix_start);
    let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
    let fraction = fraction.trim_end_matches('0');
    if number.is_empty() || number == "." || fraction.contains('.') {
        return None;
    }
    let digits = format!("0{whole}{fraction}").parse::<i128>().ok()?;
    if text.starts_with('-') && digits != 0 {
        return None;
    }
    let fraction_len: i32 = fraction.len().try_into().ok()?;
    let (binary_factor, decimal_shift) = match suffix {
        "Ki" => (1 << 10, 0),
        "Mi" => (1 << 20, 0),
        "Gi" => (1 << 30, 0),
        "Ti" => (1 << 40, 0),
        "Pi" => (1 << 50, 0),
        "Ei" => (1 << 60, 0),
        "n" => (1, -9),
        "u" => (1, -6),
        "m" => (1, -3),
        "" => (1, 0),
        "k" => (1, 3),
        "M" => (1, 6),
        "G" => (1, 9),
        "T" => (1, 12),
        "P" => (1, 15),
        "E" => (1, 18),
        _ => {
            let exponent = suffix.strip_prefix(['e', 'E'])?.parse::<i32>().ok()?;
            (1, exponent)
        }
    };
    let coefficient = digits.checked_mul(binary_factor)?;
    let scale = decimal_shift.checked_add(9)?.checked_sub(fraction_len)?;
    let nanos = if scale >= 0 {
        coefficient.checked_mul(10_i128.checked_pow(scale.unsigned_abs())?)?
    } else {
        // Kubernetes rounds positive fractional nanounits up while parsing.
        let divisor = 10_i128.checked_pow(scale.unsigned_abs())?;
        coefficient / divisor + i128::from(coefficient % divisor != 0)
    };
    (nanos <= MAX).then_some(nanos)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn review(source: &str) -> Vec<Diag> {
        scan(Path::new("workload.yaml"), source.as_bytes())
    }

    fn locations(findings: &[Diag]) -> Vec<(&str, usize, usize)> {
        findings
            .iter()
            .map(|finding| (finding.id.as_str(), finding.line, finding.col))
            .collect()
    }

    #[test]
    fn reports_only_the_fields_that_prevent_deployment() {
        let source = "apiVersion: apps/v1
kind: Deployment
metadata: {name: checkout}
spec:
  minReadySeconds: 30
  progressDeadlineSeconds: 30
  strategy:
    rollingUpdate:
      maxSurge: '0%'
      maxUnavailable: 0
  selector: {matchLabels: {app: checkout}}
  template:
    metadata: {labels: {app: cart}}
    spec:
      containers:
      - name: checkout
        ports: [{containerPort: 8080}]
        readinessProbe: {tcpSocket: {port: 8080}}
";
        let findings = review(source);
        assert_eq!(
            locations(&findings),
            [
                (INVALID_PROGRESS_DEADLINE, 6, 28),
                (ZERO_ROLLOUT_BUDGET, 10, 23),
                (SELECTOR_MISMATCH, 11, 33),
            ]
        );
        assert!(findings.iter().all(|finding| {
            finding.path == "workload.yaml" && finding.confidence == Some(Confidence::High)
        }));
    }

    #[test]
    fn checks_set_based_selectors_against_present_and_absent_labels() {
        for (expression, mismatched) in [
            ("{key: tier, operator: In, values: [api]}", true),
            ("{key: tier, operator: In, values: [api, worker]}", false),
            ("{key: tier, operator: NotIn, values: [worker]}", true),
            ("{key: missing, operator: NotIn, values: [worker]}", false),
            ("{key: missing, operator: Exists}", true),
            ("{key: tier, operator: Exists, values: []}", false),
            ("{key: tier, operator: DoesNotExist}", true),
            ("{key: missing, operator: DoesNotExist}", false),
            ("{key: tier, operator: In, values: []}", false),
            ("{key: missing, operator: Exists, values: api}", false),
        ] {
            for match_labels in ["", "    matchLabels: {tier: worker}\n"] {
                let source = format!(
                    "apiVersion: apps/v1\nkind: Deployment\nspec:\n  selector:\n{match_labels}    matchExpressions:\n      - {expression}\n  template:\n    metadata: {{labels: {{tier: worker}}}}\n    spec: {{containers: [{{name: app, image: example/app}}]}}\n"
                );
                let findings = review(&source);
                assert_eq!(findings.len(), usize::from(mismatched), "{source}");
                if mismatched {
                    assert_eq!(
                        locations(&findings),
                        [(
                            SELECTOR_MISMATCH,
                            6 + usize::from(!match_labels.is_empty()),
                            15
                        )],
                        "{source}"
                    );
                }
            }
        }
    }

    #[test]
    fn reports_required_labels_missing_from_pod_template_metadata() {
        for (api, kind, selector) in [
            ("apps/v1", "ReplicaSet", "{matchLabels: {tier: worker}}"),
            (
                "apps/v1",
                "Deployment",
                "{matchExpressions: [{key: tier, operator: Exists}]}",
            ),
            ("v1", "ReplicationController", "{tier: worker}"),
        ] {
            let source = format!(
                "apiVersion: {api}\nkind: {kind}\nspec:\n  selector: {selector}\n  template:\n    spec: {{containers: [{{name: app, image: example/app}}]}}\n"
            );
            let findings = review(&source);
            assert_eq!(findings.len(), 1, "{source}");
            assert_eq!(findings[0].id, SELECTOR_MISMATCH, "{source}");
        }
    }

    #[test]
    fn compares_null_selector_and_template_label_values_as_empty_strings() {
        for (selector, labels, mismatched) in [
            ("matchLabels: {app: frontend}", "{app: null}", true),
            ("matchLabels: {app: null}", "{app: frontend}", true),
            ("matchLabels: {app: Null}", "{app: NULL}", false),
            ("matchLabels: {app: ''}", "{app: ~}", false),
            ("matchLabels: {app: null}", "{}", true),
            ("matchLabels: {app: 'null'}", "{app: null}", true),
            ("matchLabels: {app: 'NULL'}", "{app: 'NULL'}", false),
            (
                "matchExpressions: [{key: app, operator: In, values: [null]}]",
                "{app: frontend}",
                true,
            ),
            (
                "matchExpressions: [{key: app, operator: In, values: [null]}]",
                "{app: }",
                false,
            ),
            (
                "matchExpressions: [{key: app, operator: NotIn, values: [null]}]",
                "{app: ~}",
                true,
            ),
        ] {
            let source = format!(
                "apiVersion: apps/v1\nkind: Deployment\nspec:\n  selector: {{{selector}}}\n  template:\n    metadata: {{labels: {labels}}}\n    spec: {{containers: [{{name: app, image: example/app}}]}}\n"
            );
            let findings = review(&source);
            assert_eq!(findings.len(), usize::from(mismatched), "{source}");
            if mismatched {
                assert_eq!(findings[0].id, SELECTOR_MISMATCH, "{source}");
                assert_eq!(findings[0].line, 4, "{source}");
            }
        }
    }

    #[test]
    fn checks_manual_jobs_and_rejects_explicit_cronjob_selectors() {
        let job = "apiVersion: batch/v1\nkind: Job\nspec:\n  manualSelector: true\n  selector: {matchLabels: {app: other}}\n  template:\n    metadata: {labels: {app: demo}}\n    spec: {restartPolicy: Never, containers: [{name: app, image: busybox}]}\n";
        let findings = review(job);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, SELECTOR_MISMATCH);
        assert!(review(&job.replace("app: other", "app: demo")).is_empty());

        for (fields, invalid) in [
            ("selector: {matchLabels: {app: demo}}", true),
            ("manualSelector: true", true),
            ("manualSelector: false", false),
            ("selector: null", false),
        ] {
            let cronjob = format!(
                "apiVersion: batch/v1\nkind: CronJob\nspec:\n  schedule: '* * * * *'\n  jobTemplate:\n    spec:\n      {fields}\n      template:\n        metadata: {{labels: {{app: demo}}}}\n        spec: {{restartPolicy: Never, containers: [{{name: app, image: busybox}}]}}\n"
            );
            let findings = review(&cronjob);
            assert_eq!(findings.len(), usize::from(invalid), "{cronjob}");
            if invalid {
                assert_eq!(findings[0].id, CRONJOB_MANUAL_SELECTOR);
                assert_eq!(findings[0].line, 7);
            }
        }
    }

    #[test]
    fn unsupported_list_items_do_not_hide_findings_in_sibling_workloads() {
        let source = "apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: ConfigMap
  data: {greeting: 'Hello {{name}}'}
- apiVersion: apps/v1
  kind: Deployment
  metadata: {name: '{{ .Release.Name }}'}
  spec: {progressDeadlineSeconds: 0}
- apiVersion: apps/v1
  kind: Deployment
  spec: {progressDeadlineSeconds: 0}
";
        let findings = review(source);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, INVALID_PROGRESS_DEADLINE);
        assert_eq!(findings[0].line, 13);
    }

    #[test]
    fn typed_list_supplies_workload_identity_to_its_items() {
        let source = r#"{
  "apiVersion": "apps/v1",
  "kind": "DeploymentList",
  "items": [
    {"spec": {"progressDeadlineSeconds": 0}},
    {"apiVersion": "apps/v1", "kind": "Deployment", "spec": {"progressDeadlineSeconds": 0}},
    {"kind": "DaemonSet", "spec": {"progressDeadlineSeconds": 0}},
    {"apiVersion": "example.com/v1", "spec": {"progressDeadlineSeconds": 0}}
  ]
}"#;
        let findings = review(source);
        assert_eq!(
            findings
                .iter()
                .map(|f| (f.id.as_str(), f.line))
                .collect::<Vec<_>>(),
            [
                (INVALID_PROGRESS_DEADLINE, 5),
                (INVALID_PROGRESS_DEADLINE, 6)
            ]
        );
        assert!(review(&source.replacen("apps/v1", "example.com/v1", 1)).is_empty());
    }

    #[test]
    fn deeply_nested_documents_and_list_items_keep_later_workloads_visible() {
        let nested = format!("{}0{}", "[{value: ".repeat(40), "}]".repeat(40));
        let source = format!(
            "apiVersion: example.com/v1\nkind: Custom\nspec: {nested}\n\
             ---\napiVersion: v1\nkind: List\nitems:\n\
             - apiVersion: apps/v1\n  kind: Deployment\n  spec: {{progressDeadlineSeconds: 0, extension: {nested}}}\n\
             - apiVersion: apps/v1\n  kind: Deployment\n  spec: {{progressDeadlineSeconds: 0}}\n\
             ---\napiVersion: apps/v1\nkind: Deployment\nspec: {{progressDeadlineSeconds: 0}}\n"
        );
        assert_eq!(
            locations(&review(&source)),
            [
                (INVALID_PROGRESS_DEADLINE, 13, 35),
                (INVALID_PROGRESS_DEADLINE, 17, 33),
            ]
        );
    }

    #[test]
    fn does_not_treat_resolved_percentages_or_recreate_as_a_zero_budget() {
        for strategy in [
            "{rollingUpdate: {maxSurge: 0, maxUnavailable: '25%'}}",
            "{rollingUpdate: {maxSurge: '25%', maxUnavailable: 0}}",
            "{rollingUpdate: {maxSurge: '1%', maxUnavailable: '1%'}}",
            "{rollingUpdate: {maxSurge: 0}}",
            "{rollingUpdate: {maxSurge: '0', maxUnavailable: 0}}",
            "{type: Recreate, rollingUpdate: {maxSurge: 0, maxUnavailable: 0}}",
        ] {
            let source = format!(
                "apiVersion: apps/v1\nkind: Deployment\nspec:\n  replicas: 1\n  strategy: {strategy}"
            );
            assert!(review(&source).is_empty(), "{source}");
        }
    }

    #[test]
    fn recognizes_unquoted_yaml_numbers_that_decode_as_rollout_integers() {
        for (surge, expected) in [
            ("0x0", true),
            ("00", true),
            ("0o0", true),
            ("0b0", true),
            ("-0X0", true),
            ("0_0", true),
            ("0.0", true),
            ("-0.0", true),
            ("0e0", true),
            (".0", true),
            (".0_0", true),
            ("._0", false),
            (".0_", false),
            ("0x1", false),
            ("0x-0", false),
            ("0.5", false),
            ("-0.5", false),
            ("_0", false),
            ("'0x0'", false),
            ("'00'", false),
            ("'0.0'", false),
            ("'0%'", true),
        ] {
            let source = format!(
                "apiVersion: apps/v1\nkind: Deployment\nspec:\n  strategy: {{rollingUpdate: {{maxSurge: {surge}, maxUnavailable: 0}}}}\n"
            );
            assert_eq!(
                review(&source)
                    .iter()
                    .any(|finding| finding.id == ZERO_ROLLOUT_BUDGET),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    fn applies_empty_string_defaults_to_workload_policies() {
        let source = "apiVersion: apps/v1
kind: Deployment
spec:
  strategy: {type: '', rollingUpdate: {maxSurge: 0, maxUnavailable: 0}}
---
apiVersion: v1
kind: Pod
spec:
  restartPolicy: ''
  containers:
  - name: server
    ports: [{containerPort: 8080}]
";
        assert_eq!(
            locations(&review(source)),
            [
                (ZERO_ROLLOUT_BUDGET, 4, 69),
                (MISSING_READINESS_PROBE, 12, 12),
            ]
        );
    }

    #[test]
    fn only_applies_progress_defaults_for_absent_fields() {
        for (fields, expected) in [
            ("  minReadySeconds: 600\n", true),
            ("  minReadySeconds: 599\n", false),
            (
                "  minReadySeconds: 700\n  progressDeadlineSeconds: null\n",
                true,
            ),
            ("  progressDeadlineSeconds: 0\n", true),
            ("  progressDeadlineSeconds: 1\n", false),
            ("  minReadySeconds: '600'\n", false),
            (
                "  minReadySeconds: 010\n  progressDeadlineSeconds: 0x8\n",
                true,
            ),
            (
                "  minReadySeconds: 010\n  progressDeadlineSeconds: 0x9\n",
                false,
            ),
            (
                "  minReadySeconds: 8\n  progressDeadlineSeconds: 08\n",
                true,
            ),
            (
                "  minReadySeconds: 8\n  progressDeadlineSeconds: 08.1\n",
                false,
            ),
            ("  minReadySeconds: 0x7fffffff\n", true),
            ("  minReadySeconds: 0x80000000\n", false),
            ("  minReadySeconds: 2147483647.0\n", true),
            ("  minReadySeconds: 2147483648.0\n", false),
        ] {
            let source = format!("apiVersion: apps/v1\nkind: Deployment\nspec:\n{fields}");
            assert_eq!(
                review(&source)
                    .iter()
                    .any(|finding| finding.id == INVALID_PROGRESS_DEADLINE),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    fn distinguishes_sidecars_init_containers_and_batch_workloads() {
        let containers = "containers:
      - name: http
        ports: [{containerPort: 8080}]
        readinessProbe: null
      - name: worker
      - name: health
        ports: [{containerPort: 8081}]
        readinessProbe: {tcpSocket: {port: 8081}}
      initContainers:
      - name: migrate
        ports: [{containerPort: 8082}]
        resources: {requests: {cpu: 1}, limits: {cpu: '500m'}}
      - name: proxy
        restartPolicy: Always
        ports: [{containerPort: 8083}]
      - name: telemetry
        restartPolicy: Always
        ports: [{containerPort: 8084}]
        readinessProbe: {tcpSocket: {port: 8084}}
";
        for (api, kind, readiness_count) in [
            ("apps/v1", "Deployment", 2),
            ("apps/v1", "StatefulSet", 2),
            ("apps/v1", "DaemonSet", 2),
            ("apps/v1", "ReplicaSet", 2),
            ("v1", "ReplicationController", 2),
            ("batch/v1", "Job", 0),
            ("my-company.com/v1", "Deployment", 0),
        ] {
            let source = format!(
                "apiVersion: {api}\nkind: {kind}\nspec:\n  template:\n    spec:\n      {containers}"
            );
            let findings = review(&source);
            assert_eq!(
                findings
                    .iter()
                    .filter(|finding| finding.id == MISSING_READINESS_PROBE)
                    .count(),
                readiness_count,
                "{kind}"
            );
            assert_eq!(
                findings
                    .iter()
                    .filter(|finding| finding.id == REQUEST_EXCEEDS_LIMIT)
                    .count(),
                usize::from(api != "my-company.com/v1"),
                "{kind}"
            );
        }
    }

    #[test]
    fn scans_lists_multiple_documents_and_cronjob_templates() {
        let source = "apiVersion: v1
kind: ConfigMap
data:
  unrelated: |
    ---
    These are not manifests.
---
apiVersion: v1
kind: List
items:
- apiVersion: batch/v1
  kind: CronJob
  spec:
    jobTemplate:
      spec:
        template:
          spec:
            containers:
            - name: job
              ports: [{containerPort: 8080}]
              resources:
                requests: {memory: 2Gi}
                limits: {memory: 1500Mi}
- apiVersion: fake.example/v1
  kind: Pod
  spec: {containers: [{ports: [{containerPort: 1234}]}]}
---
apiVersion: v1
kind: Pod
spec:
  containers:
  - name: service
    ports: [{containerPort: 443}]
  resources:
    requests: {cpu: 1.5}
    limits: {cpu: 1499m}
";
        assert_eq!(
            locations(&review(source)),
            [
                (REQUEST_EXCEEDS_LIMIT, 22, 36),
                (MISSING_READINESS_PROBE, 33, 12),
                (REQUEST_EXCEEDS_LIMIT, 35, 21),
            ]
        );
    }

    #[test]
    fn parses_exact_decimal_binary_and_exponent_quantities() {
        for (first, second) in [
            ("1Ki", "1024"),
            ("1.5Gi", "1536Mi"),
            ("1536k", "1.536M"),
            ("0.500000000", "500m"),
            (".0", "0"),
            ("0.0251", "25100u"),
            ("+9E-3", "9000000n"),
            ("1e3", "1k"),
            ("0.0000000001", "1n"),
            ("0.1020000001", "102000001n"),
        ] {
            assert!(quantity(first).is_some(), "{first}");
            assert_eq!(quantity(first), quantity(second), "{first} != {second}");
        }
        for invalid in ["500MB", "e6", "1p", "-1Gi", "1.2.3", "1e999"] {
            assert_eq!(quantity(invalid), None, "{invalid}");
        }

        let source = "apiVersion: v1
kind: Pod
spec:
  restartPolicy: Never
  containers:
  - name: worker
    ports: [{containerPort: 8080}]
    resources:
      requests: {cpu: '9007199254740993m', memory: 1Gi, ephemeral-storage: 10M}
      limits: {cpu: '9007199254740992m', memory: 1024Mi, ephemeral-storage: 9Mi}
  - name: ambiguous
    resources:
      requests: {cpu: 010, memory: 100000000000.000000001}
      limits: {cpu: 8, memory: 100000000000}
  - name: limit-only
    resources:
      limits: {cpu: '100m', memory: 1Gi}
";
        let findings = review(source);
        assert_eq!(
            locations(&findings),
            [
                (REQUEST_EXCEEDS_LIMIT, 9, 23),
                (REQUEST_EXCEEDS_LIMIT, 9, 76)
            ]
        );
    }

    #[test]
    fn compares_resource_quantities_after_milli_rounding() {
        let source = "apiVersion: v1
kind: Pod
spec:
  resources:
    requests:
      cpu: '1001u'
      memory: '10.000999'
    limits:
      cpu: '1m'
      memory: '10.000001'
  containers:
  - name: server
    resources:
      requests:
        cpu: '999u'
        ephemeral-storage: '10.001001'
      limits:
        cpu: '1u'
        ephemeral-storage: '10.001'
";
        assert_eq!(
            locations(&review(source)),
            [
                (REQUEST_EXCEEDS_LIMIT, 6, 12),
                (REQUEST_EXCEEDS_LIMIT, 16, 28)
            ]
        );
    }

    #[test]
    fn resolves_unquoted_yaml_numbers_before_parsing_quantities() {
        for (resource, request, limit, expected) in [
            ("cpu", "0x1", "500m", true),
            ("cpu", "0b1", "500m", true),
            ("cpu", "01", "500m", true),
            ("cpu", "0_1", "500m", true),
            ("cpu", "0_8", "500m", true),
            ("cpu", "1_5.0", "500m", true),
            ("cpu", "0_8", "8500m", false),
            ("cpu", "'0_8'", "500m", false),
            ("cpu", "'1_5.0'", "500m", false),
            ("cpu", "1", "-0.0", true),
            ("cpu", "1", "'-0.0'", true),
            ("cpu", "1", "-0.0000000001", false),
            ("cpu", "1", "'-0.0000000001'", false),
            ("cpu", "0x0", "500m", false),
            ("cpu", "0x1", "1500m", false),
            ("cpu", "'0x1'", "500m", false),
            ("cpu", "1e0", "500m", true),
            ("cpu", "010", "9", false),
            ("cpu", "'010'", "9", true),
            ("memory", "0x100000000", "3Gi", true),
            ("memory", "0x7fffffffffffffff", "7Ei", true),
            ("memory", "0x8000000000000000", "3Gi", false),
        ] {
            let source = format!(
                "apiVersion: v1\nkind: Pod\nspec:\n  resources:\n    requests: {{{resource}: {request}}}\n    limits: {{{resource}: {limit}}}\n"
            );
            assert_eq!(
                review(&source)
                    .iter()
                    .any(|finding| finding.id == REQUEST_EXCEEDS_LIMIT),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    fn compares_fractional_nanounits_after_decoding_and_defaulting() {
        let source = "apiVersion: v1
kind: Pod
spec:
  containers:
  - name: exceeds
    resources:
      requests: {cpu: '0.1020000001'}
      limits: {cpu: 102m}
  - name: equal
    resources:
      requests: {cpu: '0.1020000001'}
      limits: {cpu: 103m}
  - name: ambiguous
    resources:
      requests: {cpu: 0.1020000000000000000000000001}
      limits: {cpu: 102m}
";
        assert_eq!(locations(&review(source)), [(REQUEST_EXCEEDS_LIMIT, 7, 23)]);
    }

    #[test]
    fn does_not_guess_at_templates_or_non_manifests() {
        for source in [
            "name: CI\non: [push]\njobs: {deploy: {runs-on: ubuntu-latest, steps: [{run: kubectl apply -f deployment.yaml}]}}",
            "kind: Deployment\napiVersion: example.com/v1\nspec: {progressDeadlineSeconds: 0}",
            "kind: Deployment\nspec: {progressDeadlineSeconds: 0}",
            "apiVersion: apps/v1\nkind: Deployment\nkind: Workflow\nspec: {progressDeadlineSeconds: 0}",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: '{{ .Release.Name }}'}\nspec: {progressDeadlineSeconds: 0}",
            "{{- if .Values.enabled }}\napiVersion: apps/v1\nkind: Deployment\nspec: {progressDeadlineSeconds: 0}\n{{- end }}",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata: {labels: &labels {app: foo}}\nspec: {progressDeadlineSeconds: 0, selector: {matchLabels: *labels}}",
            "apiVersion: apps/v1\nkind: Deployment\nspec: {progressDeadlineSeconds: [",
        ] {
            assert!(review(source).is_empty(), "{source}");
        }
        assert!(scan(Path::new("invalid.yaml"), &[0xff]).is_empty());
    }

    #[test]
    fn common_yaml_edge_cases_keep_their_document_and_coordinates() {
        let source = "%YAML 1.2\r\n---\r\n{kind: Deployment, apiVersion: apps/v1, spec: {progressDeadlineSeconds: 0}}\r\n...\r\n---\r\nkind: Deployment\r\napiVersion: apps/v1\r\nspec: {progressDeadlineSeconds: 0}\r\n";
        assert_eq!(
            locations(&review(source)),
            [
                (INVALID_PROGRESS_DEADLINE, 3, 73),
                (INVALID_PROGRESS_DEADLINE, 8, 33)
            ]
        );
    }
}
