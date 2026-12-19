//! Loop-dependent Django database reads and writes. QuerySet construction
//! and execution are separate, so a filter alone is insufficient evidence.

use super::diagnostic;
use crate::commands::scan::Diag;
use crate::evidence::Confidence;
use std::collections::HashMap;
use std::path::Path;
use tree_sitter::Node;

const RULE: &str = "perf.django.query_in_loop";

pub(crate) fn scan(root: Node<'_>, bytes: &[u8], path: &Path, lang: &str) -> Vec<Diag> {
    if lang != "python" || !has_manager(bytes) {
        return Vec::new();
    }

    let mut findings = Vec::new();
    Scan {
        bytes,
        output: Output::Diagnostics(path, &mut findings),
    }
    .visit(root, &mut Bindings::new(), 0);
    findings
}

fn has_manager(bytes: &[u8]) -> bool {
    bytes
        .windows(7)
        .any(|word| matches!(word, b"objects" | b"manager"))
}

/// QuerySet construction and execution can occur in different statements.
/// Keep one link per operation, even when many aliases share a long chain.
#[derive(Default)]
pub(crate) struct ReadSites {
    links: HashMap<usize, QueryLink>,
}

struct QueryLink {
    span: std::ops::Range<usize>,
    previous: Option<usize>,
    executed: bool,
}

impl ReadSites {
    pub(crate) fn collect(site: Node<'_>, bytes: &[u8]) -> Self {
        let mut sites = Self::default();
        if has_manager(bytes) && bytes.windows(6).any(|s| matches!(s, b"models" | b"django")) {
            let mut root = site;
            while let Some(parent) = root.parent() {
                root = parent;
            }
            Scan {
                bytes,
                output: Output::Reads(&mut sites),
            }
            .visit(root, &mut Bindings::new(), 0);
        }
        sites
    }

    fn record(&mut self, node: Node<'_>, previous: Option<usize>, executed: bool) {
        if previous == Some(node.id()) {
            // Direct iteration or a truth test evaluates the call itself.
            if let Some(link) = self.links.get_mut(&node.id()) {
                link.executed = true;
            }
        } else if self.links.len() < 4096 {
            self.links.insert(
                node.id(),
                QueryLink {
                    span: node.byte_range(),
                    previous,
                    executed,
                },
            );
        }
    }

    /// Return the execution site followed by its QuerySet constructors.
    /// Do not bind predicates from a different scope to this helper's formals.
    pub(crate) fn chain<'t>(&self, function: Node<'t>, site: Node<'t>) -> Option<Vec<Node<'t>>> {
        let mut link = self.links.get(&site.id())?;
        if !link.executed {
            return None;
        }
        let mut calls = vec![site];
        while let Some(id) = link.previous {
            if calls.len() >= 48 {
                return None;
            }
            link = self.links.get(&id)?;
            let node = function.named_descendant_for_byte_range(link.span.start, link.span.end)?;
            if node.id() != id {
                return None;
            }
            calls.push(node);
        }
        Some(calls)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Kind {
    #[default]
    Unknown,
    Django,
    DjangoApps,
    AppRegistry,
    DjangoDb,
    Models(Confidence),
    BaseModel,
    Model(Confidence),
    Manager(Confidence),
    QuerySet(Confidence),
    CachedQuerySet(Confidence),
    QueryIterator(Confidence),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct LoopOrigin {
    start: usize,
    line: usize,
}

impl LoopOrigin {
    fn at(node: Node<'_>) -> Self {
        Self {
            start: node.start_byte(),
            line: node.start_position().row + 1,
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Value {
    kind: Kind,
    loop_origin: Option<LoopOrigin>,
    queryset_site: Option<usize>,
}

impl Value {
    fn from_kind(kind: Kind) -> Self {
        Self {
            kind,
            ..Self::default()
        }
    }

    fn depending_on(loop_origin: Option<LoopOrigin>) -> Self {
        Self {
            loop_origin,
            ..Self::default()
        }
    }

    fn queryset(self) -> Option<Confidence> {
        match self.kind {
            Kind::Manager(confidence)
            | Kind::QuerySet(confidence)
            | Kind::CachedQuerySet(confidence) => Some(confidence),
            _ => None,
        }
    }

    fn merge(self, other: Self) -> Self {
        if self.loop_origin != other.loop_origin {
            return Self::default();
        }
        let kind = match (self.kind, other.kind) {
            (left, right) if left == right => left,
            (Kind::QuerySet(uncached), Kind::CachedQuerySet(cached))
            | (Kind::CachedQuerySet(cached), Kind::QuerySet(uncached))
                if uncached == cached =>
            {
                Kind::QuerySet(uncached)
            }
            _ => Kind::Unknown,
        };
        Self {
            kind,
            loop_origin: self.loop_origin,
            queryset_site: self.queryset_site.filter(|site| {
                Some(*site) == other.queryset_site
                    && matches!(kind, Kind::QuerySet(_) | Kind::CachedQuerySet(_))
            }),
        }
    }
}

type Bindings<'src> = HashMap<&'src str, Value>;

#[derive(Default)]
struct Condition<'src> {
    when_true: Option<Bindings<'src>>,
    when_false: Option<Bindings<'src>>,
    loop_origin: Option<LoopOrigin>,
}

impl<'src> Condition<'src> {
    fn evaluated(
        bindings: Bindings<'src>,
        truth: Option<bool>,
        loop_origin: Option<LoopOrigin>,
    ) -> Self {
        let (when_true, when_false) = match truth {
            Some(true) => (Some(bindings), None),
            Some(false) => (None, Some(bindings)),
            None => (Some(bindings.clone()), Some(bindings)),
        };
        Self {
            when_true,
            when_false,
            loop_origin,
        }
    }

    fn split(self, and: bool) -> (Option<Bindings<'src>>, Option<Bindings<'src>>) {
        if and {
            (self.when_true, self.when_false)
        } else {
            (self.when_false, self.when_true)
        }
    }
}

struct Scan<'src> {
    bytes: &'src [u8],
    output: Output<'src>,
}

enum Output<'a> {
    Diagnostics(&'a Path, &'a mut Vec<Diag>),
    Reads(&'a mut ReadSites),
}

impl<'src> Scan<'src> {
    fn text(&self, node: Node<'_>) -> &'src str {
        node.utf8_text(self.bytes).unwrap_or_default()
    }

    fn literal_truth(&self, node: Node<'_>) -> Option<bool> {
        self.literal_truth_at(node, 0)
    }

    fn literal_truth_at(&self, node: Node<'_>, depth: usize) -> Option<bool> {
        if depth >= 128 {
            return None;
        }
        let node = unparenthesized(node);
        if let Some((left, and, right)) = boolean_operands(node) {
            return match self.literal_truth_at(left, depth + 1) {
                Some(truth) if truth != and => Some(truth),
                Some(_) => self.literal_truth_at(right, depth + 1),
                None => self
                    .literal_truth_at(right, depth + 1)
                    .filter(|truth| *truth != and),
            };
        }
        let (_, node) = unwrap_numeric_sign(node)?;
        let text = self.text(node).trim_end_matches(['j', 'J']);
        match node.kind() {
            "true" => Some(true),
            "false" | "none" => Some(false),
            "integer" => {
                let (digits, _) = integer_digits(text);
                Some(digits.bytes().any(|digit| !matches!(digit, b'0' | b'_')))
            }
            "float" => text
                .replace('_', "")
                .parse::<f64>()
                .ok()
                .map(|value| value != 0.0),
            _ => None,
        }
    }

    fn literal_index(&self, node: Node<'_>) -> Option<i128> {
        let (negative, node) = unwrap_numeric_sign(node)?;
        let value = match node.kind() {
            "true" => 1,
            "false" => 0,
            "integer" if !self.text(node).ends_with(['j', 'J']) => {
                let (digits, radix) = integer_digits(self.text(node));
                i128::from_str_radix(&digits.replace('_', ""), radix).ok()?
            }
            _ => return None,
        };
        Some(if negative { -value } else { value })
    }

    fn is_query_integer_index(&self, index: Node<'_>) -> bool {
        let index = unparenthesized(index);
        if let Some(index) = self.literal_index(index) {
            return index >= 0;
        }
        let (_, index) = unwrap_numeric_sign(index).unwrap_or((false, index));
        let kind = index.kind();
        !matches!(
            kind,
            "tuple"
                | "float"
                | "string"
                | "concatenated_string"
                | "none"
                | "ellipsis"
                | "list"
                | "dictionary"
                | "set"
        ) && !(kind == "integer" && self.text(index).ends_with(['j', 'J']))
    }

    fn visit(&mut self, node: Node<'_>, bindings: &mut Bindings<'src>, depth: usize) -> Value {
        // Python expressions can nest much more deeply in a recovered tree
        // than the interpreter accepts. Bound recursion independently of it.
        if depth >= 128 || node.is_error() || node.is_missing() {
            return Value::default();
        }
        let depth = depth + 1;
        match node.kind() {
            "identifier" => bindings.get(self.text(node)).copied().unwrap_or_default(),
            "import_statement" | "import_from_statement" => {
                self.import(node, bindings);
                Value::default()
            }
            "function_definition" | "class_definition" | "lambda" => {
                self.definition(node, bindings, depth);
                Value::default()
            }
            "assignment" | "named_expression" | "augmented_assignment" => {
                let value = self.field(node, "right", bindings, depth);
                let value = if node.kind() == "named_expression" {
                    self.field(node, "value", bindings, depth)
                } else if node.kind() == "augmented_assignment" {
                    let previous = self.field(node, "left", bindings, depth);
                    Value::depending_on(previous.loop_origin.max(value.loop_origin))
                } else {
                    value
                };
                if let Some(target) = node
                    .child_by_field_name("left")
                    .or_else(|| node.child_by_field_name("name"))
                {
                    self.bind_target(target, bindings, value, depth);
                }
                value
            }
            "as_pattern" => {
                let value = node
                    .named_child(0)
                    .map(|source| self.visit(source, bindings, depth))
                    .unwrap_or_default();
                if let Some(target) = node.child_by_field_name("alias") {
                    self.bind_target(
                        target,
                        bindings,
                        Value::depending_on(value.loop_origin),
                        depth,
                    );
                }
                value
            }
            "for_statement" => self.for_loop(node, bindings, depth),
            "list_comprehension" | "set_comprehension" | "dictionary_comprehension" => {
                self.comprehension(node, bindings, depth)
            }
            "generator_expression" => {
                // Only the first iterable is evaluated when creating a generator.
                let mut cursor = node.walk();
                if let Some(iterable) = node
                    .named_children(&mut cursor)
                    .find(|n| n.kind() == "for_in_clause")
                {
                    self.iterable(iterable, bindings, depth);
                }
                Value::default()
            }
            "if_statement" => {
                self.branches(node, bindings, depth);
                Value::default()
            }
            "assert_statement" => {
                let mut cursor = node.walk();
                let mut expressions = node
                    .named_children(&mut cursor)
                    .filter(|child| !child.is_extra());
                if let Some(test) = expressions.next() {
                    let condition = self.truth_test(test, bindings.clone(), depth);
                    if let Some(mut failed) = condition.when_false
                        && let Some(message) = expressions.next()
                    {
                        self.visit(message, &mut failed, depth);
                    }
                    if let Some(passed) = condition.when_true {
                        *bindings = passed;
                    }
                }
                Value::default()
            }
            "while_statement" => {
                let mut condition = self.test_field(node, bindings.clone(), depth);
                if let Some(mut body) = condition.when_true {
                    self.field(node, "body", &mut body, depth);
                    join_branches(&mut condition.when_false, Some(body));
                }
                if let Some(exit) = condition.when_false {
                    *bindings = exit;
                }
                self.field(node, "alternative", bindings, depth);
                Value::default()
            }
            "conditional_expression" => self.conditional_value(node, bindings, depth),
            "boolean_operator" => self.boolean_value(node, bindings, depth),
            "comparison_operator" => self.comparison(node, bindings, depth),
            "try_statement" | "match_statement" => {
                // Alternatives can execute independently. Bindings from one
                // arm cannot serve as proof for evaluation in a sibling arm.
                let mut cursor = node.walk();
                let mut merged = bindings.clone();
                for child in node.named_children(&mut cursor) {
                    let mut branch = bindings.clone();
                    self.visit(child, &mut branch, depth);
                    merge_bindings(&mut merged, &branch);
                }
                *bindings = merged;
                Value::default()
            }
            "block" | "module" => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    self.visit(child, bindings, depth);
                    if exits_block(child) {
                        break;
                    }
                }
                Value::default()
            }
            "attribute" => {
                let mut value = self.field(node, "object", bindings, depth);
                let name = node
                    .child_by_field_name("attribute")
                    .map(|n| self.text(n))
                    .unwrap_or_default();
                value.kind = match (value.kind, name) {
                    (Kind::Django, "apps") => Kind::DjangoApps,
                    (Kind::DjangoApps, "apps") => Kind::AppRegistry,
                    (Kind::Django, "db") => Kind::DjangoDb,
                    (Kind::DjangoDb, "models") => Kind::Models(Confidence::High),
                    (Kind::Models(Confidence::High), "Model") => Kind::BaseModel,
                    (Kind::Models(confidence), name) if model_name(name) => Kind::Model(confidence),
                    (Kind::Model(confidence), "objects" | "_default_manager" | "_base_manager") => {
                        Kind::Manager(confidence)
                    }
                    _ => Kind::Unknown,
                };
                value.queryset_site = None;
                value
            }
            "call" => self.call(node, bindings, depth),
            "subscript" => self.subscript(node, bindings, depth),
            "keyword_argument" => self.field(node, "value", bindings, depth),
            "parenthesized_expression" => {
                let expression = unparenthesized(node);
                if expression == node {
                    Value::default()
                } else {
                    self.visit(expression, bindings, depth)
                }
            }
            "not_operator" => {
                let mut condition = self.truth_test(node, bindings.clone(), depth);
                join_branches(&mut condition.when_true, condition.when_false);
                if let Some(exit) = condition.when_true {
                    *bindings = exit;
                }
                Value::depending_on(condition.loop_origin)
            }
            _ => {
                let mut cursor = node.walk();
                let mut dependence = None;
                for child in node.named_children(&mut cursor) {
                    dependence = dependence.max(self.visit(child, bindings, depth).loop_origin);
                }
                Value::depending_on(dependence)
            }
        }
    }

    fn field(
        &mut self,
        node: Node<'_>,
        field: &str,
        bindings: &mut Bindings<'src>,
        depth: usize,
    ) -> Value {
        node.child_by_field_name(field)
            .map(|child| self.visit(child, bindings, depth))
            .unwrap_or_default()
    }

    fn bind_target(
        &self,
        target: Node<'_>,
        bindings: &mut Bindings<'src>,
        value: Value,
        depth: usize,
    ) {
        if depth >= 128 {
            return;
        }
        match target.kind() {
            "identifier" => {
                bindings.insert(self.text(target), value);
            }
            "as_pattern_target"
            | "tuple_pattern"
            | "list_pattern"
            | "pattern_list"
            | "list_splat_pattern"
            | "dictionary_splat_pattern" => {
                let mut cursor = target.walk();
                for child in target.named_children(&mut cursor) {
                    self.bind_target(
                        child,
                        bindings,
                        Value::depending_on(value.loop_origin),
                        depth + 1,
                    );
                }
            }
            _ => {}
        }
    }

    fn import(&self, node: Node<'_>, bindings: &mut Bindings<'src>) {
        if node.has_error() {
            return;
        }
        let module = node
            .child_by_field_name("module_name")
            .map(|n| self.text(n));
        let mut cursor = node.walk();
        for item in node.children_by_field_name("name", &mut cursor) {
            let (name, alias) = if item.kind() == "aliased_import" {
                let Some(name) = item.child_by_field_name("name") else {
                    continue;
                };
                (
                    self.text(name),
                    item.child_by_field_name("alias").map(|n| self.text(n)),
                )
            } else {
                (self.text(item), None)
            };
            let (bound, kind) = match module {
                Some("django") if name == "apps" => (alias.unwrap_or(name), Kind::DjangoApps),
                Some("django.apps" | "django.apps.registry") if name == "apps" => {
                    (alias.unwrap_or(name), Kind::AppRegistry)
                }
                Some("django.db") if name == "models" => {
                    (alias.unwrap_or(name), Kind::Models(Confidence::High))
                }
                Some("django.db.models" | "django.db.models.base") if name == "Model" => {
                    (alias.unwrap_or(name), Kind::BaseModel)
                }
                Some(module) if is_models_module(module) && model_name(name) => {
                    let confidence = if module.starts_with("django.") {
                        Confidence::High
                    } else {
                        Confidence::Medium
                    };
                    (alias.unwrap_or(name), Kind::Model(confidence))
                }
                Some(_) if name == "models" => {
                    (alias.unwrap_or(name), Kind::Models(Confidence::Medium))
                }
                Some(_) => (alias.unwrap_or(name), Kind::Unknown),
                None => {
                    let package = name.split('.').next().unwrap_or(name);
                    let kind = match (name, alias) {
                        ("django.apps", Some(_)) => Kind::DjangoApps,
                        ("django.db.models", Some(_)) => Kind::Models(Confidence::High),
                        ("django.db", Some(_)) => Kind::DjangoDb,
                        ("django", _) => Kind::Django,
                        (_, None) if package == "django" => Kind::Django,
                        (_, Some(_)) if is_models_module(name) => Kind::Models(Confidence::Medium),
                        _ => Kind::Unknown,
                    };
                    (alias.unwrap_or(package), kind)
                }
            };
            bindings.insert(bound, Value::from_kind(kind));
        }
    }

    fn definition(&mut self, node: Node<'_>, bindings: &mut Bindings<'src>, depth: usize) {
        let mut kind = Kind::Unknown;
        if let Some(bases) = node.child_by_field_name("superclasses") {
            let mut cursor = bases.walk();
            for base in bases.named_children(&mut cursor) {
                match self.visit(base, bindings, depth).kind {
                    Kind::BaseModel | Kind::Model(Confidence::High) => {
                        kind = Kind::Model(Confidence::High)
                    }
                    Kind::Model(confidence) if kind == Kind::Unknown => {
                        kind = Kind::Model(confidence)
                    }
                    _ => {}
                }
            }
        }

        let mut local = bindings.clone();
        for value in local.values_mut() {
            value.loop_origin = None;
        }
        if let Some(parameters) = node.child_by_field_name("parameters") {
            let mut cursor = parameters.walk();
            for parameter in parameters.named_children(&mut cursor) {
                self.field(parameter, "value", bindings, depth);
                let target =
                    parameter
                        .child_by_field_name("name")
                        .or_else(|| match parameter.kind() {
                            "typed_parameter" => parameter.named_child(0),
                            _ => Some(parameter),
                        });
                if let Some(target) = target {
                    self.bind_target(target, &mut local, Value::default(), depth);
                }
            }
        }
        self.field(node, "body", &mut local, depth);
        if let Some(name) = node.child_by_field_name("name") {
            bindings.insert(self.text(name), Value::from_kind(kind));
        }
    }

    fn for_loop(&mut self, node: Node<'_>, bindings: &mut Bindings<'src>, depth: usize) -> Value {
        let iterable = self.iterable(node, bindings, depth);
        let literal_count = literal_iterable_count(node);
        if literal_count == Some(0) {
            self.field(node, "alternative", bindings, depth);
            return Value::default();
        }
        let mut body = bindings.clone();
        let origin = if literal_count != Some(1) && can_repeat(node) {
            Some(LoopOrigin::at(node))
        } else {
            iterable.loop_origin
        };
        if let Some(target) = node.child_by_field_name("left") {
            self.bind_target(target, &mut body, Value::depending_on(origin), depth);
        }
        self.field(node, "body", &mut body, depth);
        merge_bindings(bindings, &body);
        self.field(node, "alternative", bindings, depth);
        Value::default()
    }

    fn comprehension(
        &mut self,
        node: Node<'_>,
        bindings: &mut Bindings<'src>,
        depth: usize,
    ) -> Value {
        let mut local = bindings.clone();
        let mut cursor = node.walk();
        let mut dependence = None;
        for clause in node.named_children(&mut cursor) {
            if clause.kind() == "for_in_clause" {
                let iterable = self.iterable(clause, &mut local, depth);
                let literal_count = literal_iterable_count(clause);
                if literal_count == Some(0) {
                    return Value::default();
                }
                dependence = dependence.max(
                    iterable
                        .loop_origin
                        .filter(|origin| origin.start < node.start_byte()),
                );
                let origin = if literal_count != Some(1) {
                    Some(LoopOrigin::at(clause))
                } else {
                    iterable.loop_origin
                };
                if let Some(target) = clause.child_by_field_name("left") {
                    self.bind_target(target, &mut local, Value::depending_on(origin), depth);
                }
            } else if clause.kind() == "if_clause"
                && let Some(test) = clause.named_child(0)
            {
                let condition = self.truth_test(test, local, depth);
                let Some(passed) = condition.when_true else {
                    return Value::default();
                };
                local = passed;
                dependence = dependence.max(
                    condition
                        .loop_origin
                        .filter(|origin| origin.start < node.start_byte()),
                );
            }
        }
        let item = self.field(node, "body", &mut local, depth);
        // Comprehension target names never escape to the enclosing scope.
        Value::depending_on(
            dependence.max(
                item.loop_origin
                    .filter(|origin| origin.start < node.start_byte()),
            ),
        )
    }

    fn iterable(
        &mut self,
        loop_node: Node<'_>,
        bindings: &mut Bindings<'src>,
        depth: usize,
    ) -> Value {
        let Some(expr) = loop_node.child_by_field_name("right") else {
            return Value::default();
        };
        let value = self.visit(expr, bindings, depth);
        self.evaluate(expr, expr, value, bindings, "iteration");
        value
    }

    fn test_field(
        &mut self,
        node: Node<'_>,
        bindings: Bindings<'src>,
        depth: usize,
    ) -> Condition<'src> {
        if let Some(condition) = node.child_by_field_name("condition") {
            self.truth_test(condition, bindings, depth)
        } else {
            Condition::evaluated(bindings, None, None)
        }
    }

    fn truth_test(
        &mut self,
        node: Node<'_>,
        mut bindings: Bindings<'src>,
        depth: usize,
    ) -> Condition<'src> {
        if depth >= 128 || node.has_error() {
            return Condition::evaluated(bindings, None, None);
        }
        let node = unparenthesized(node);
        if node.kind() == "not_operator"
            && let Some(argument) = node.child_by_field_name("argument")
        {
            let mut condition = self.truth_test(argument, bindings, depth + 1);
            std::mem::swap(&mut condition.when_true, &mut condition.when_false);
            return condition;
        }
        if let Some((left, and, right)) = boolean_operands(node) {
            let left = self.truth_test(left, bindings, depth + 1);
            let dependence = left.loop_origin;
            let (next, short_circuit) = left.split(and);
            let mut right = next
                .map(|next| self.truth_test(right, next, depth + 1))
                .unwrap_or_default();
            join_branches(
                if and {
                    &mut right.when_false
                } else {
                    &mut right.when_true
                },
                short_circuit,
            );
            right.loop_origin = right.loop_origin.max(dependence);
            return right;
        }
        if let Some((yes, test, no)) = conditional_operands(node) {
            let condition = self.truth_test(test, bindings, depth + 1);
            let mut yes = condition
                .when_true
                .map(|branch| self.truth_test(yes, branch, depth + 1))
                .unwrap_or_default();
            let no = condition
                .when_false
                .map(|branch| self.truth_test(no, branch, depth + 1))
                .unwrap_or_default();
            join_branches(&mut yes.when_true, no.when_true);
            join_branches(&mut yes.when_false, no.when_false);
            yes.loop_origin = yes
                .loop_origin
                .max(no.loop_origin)
                .max(condition.loop_origin);
            return yes;
        }
        let value = self.visit(node, &mut bindings, depth);
        self.evaluate(node, node, value, &mut bindings, "truth test");
        Condition::evaluated(bindings, self.literal_truth(node), value.loop_origin)
    }

    fn boolean_value(
        &mut self,
        node: Node<'_>,
        bindings: &mut Bindings<'src>,
        depth: usize,
    ) -> Value {
        let Some((left, and, right)) = boolean_operands(node) else {
            return Value::default();
        };
        let test = self.truth_test(left, bindings.clone(), depth);
        let mut dependence = test.loop_origin;
        let (next, mut exit) = test.split(and);
        let right_is_result = exit.is_none();
        let mut result = Value::default();
        if let Some(mut next) = next {
            // The right operand is returned directly when the whole
            // expression is used as a value.
            let value = self.visit(right, &mut next, depth);
            dependence = dependence.max(value.loop_origin);
            if right_is_result {
                result = value;
            }
            join_branches(&mut exit, Some(next));
        }
        if let Some(exit) = exit {
            *bindings = exit;
        }
        Value {
            loop_origin: dependence,
            ..result
        }
    }

    fn conditional_value(
        &mut self,
        node: Node<'_>,
        bindings: &mut Bindings<'src>,
        depth: usize,
    ) -> Value {
        let Some((yes, test, no)) = conditional_operands(node) else {
            return Value::default();
        };
        let condition = self.truth_test(test, bindings.clone(), depth);
        let mut dependence = condition.loop_origin;
        let mut exit = None;
        let mut result = None;
        for (expression, branch) in [(yes, condition.when_true), (no, condition.when_false)] {
            if let Some(mut branch) = branch {
                let value = self.visit(expression, &mut branch, depth);
                dependence = dependence.max(value.loop_origin);
                result = Some(result.map_or(value, |prior: Value| prior.merge(value)));
                join_branches(&mut exit, Some(branch));
            }
        }
        if let Some(exit) = exit {
            *bindings = exit;
        }
        Value {
            loop_origin: dependence,
            ..result.unwrap_or_default()
        }
    }

    fn branches(&mut self, node: Node<'_>, bindings: &mut Bindings<'src>, depth: usize) {
        let mut cursor = node.walk();
        let mut remainder = Some(bindings.clone());
        let mut merged = None;
        for arm in
            std::iter::once(node).chain(node.children_by_field_name("alternative", &mut cursor))
        {
            let Some(mut local) = remainder.take() else {
                break;
            };
            if arm.kind() == "else_clause" {
                self.visit(arm, &mut local, depth);
                join_branches(&mut merged, Some(local));
            } else {
                let condition = self.test_field(arm, local, depth);
                if let Some(mut taken) = condition.when_true {
                    self.field(arm, "consequence", &mut taken, depth);
                    join_branches(&mut merged, Some(taken));
                }
                remainder = condition.when_false;
            }
        }
        join_branches(&mut merged, remainder);
        if let Some(merged) = merged {
            *bindings = merged;
        }
    }

    fn comparison(&mut self, node: Node<'_>, bindings: &mut Bindings<'src>, depth: usize) -> Value {
        let mut operand_cursor = node.walk();
        let mut operands = node
            .named_children(&mut operand_cursor)
            .filter(|n| !n.is_extra());
        let Some(first) = operands.next() else {
            return Value::default();
        };
        let mut branch = bindings.clone();
        let mut dependence = self.visit(first, &mut branch, depth).loop_origin;
        let mut operator_cursor = node.walk();
        let mut exits = None;
        for (index, (operator, right)) in node
            .children_by_field_name("operators", &mut operator_cursor)
            .zip(operands)
            .enumerate()
        {
            if index > 0 {
                // A prior comparison in the chain can short-circuit.
                join_branches(&mut exits, Some(branch.clone()));
            }
            let value = self.visit(right, &mut branch, depth);
            if matches!(operator.kind(), "in" | "not in") {
                self.evaluate(right, right, value, &mut branch, "membership test");
            }
            dependence = dependence.max(value.loop_origin);
        }
        join_branches(&mut exits, Some(branch));
        if let Some(exits) = exits {
            *bindings = exits;
        }
        Value::depending_on(dependence)
    }

    fn call(&mut self, node: Node<'_>, bindings: &mut Bindings<'src>, depth: usize) -> Value {
        if node.has_error() {
            return Value::default();
        }
        let (Some(function), Some(arguments)) = (
            node.child_by_field_name("function"),
            node.child_by_field_name("arguments"),
        ) else {
            return Value::default();
        };
        let receiver = self.field(function, "object", bindings, depth);
        let mut dependence = receiver.loop_origin;
        let builtin = function.kind() == "identifier"
            && !bindings.contains_key(self.text(function))
            && matches!(
                self.text(function),
                "list"
                    | "tuple"
                    | "set"
                    | "len"
                    | "bool"
                    | "sorted"
                    | "iter"
                    | "next"
                    | "any"
                    | "all"
                    | "sum"
            );
        let consumes_generator = builtin
            && matches!(
                self.text(function),
                "list" | "tuple" | "set" | "sorted" | "any" | "all" | "sum"
            );
        if arguments.kind() == "generator_expression" {
            if consumes_generator {
                dependence =
                    dependence.max(self.comprehension(arguments, bindings, depth).loop_origin);
            } else {
                self.visit(arguments, bindings, depth);
            }
        } else {
            let mut cursor = arguments.walk();
            for (index, argument) in arguments
                .named_children(&mut cursor)
                .filter(|n| !n.is_extra())
                .enumerate()
            {
                let mut expression = argument;
                while expression.kind() == "parenthesized_expression"
                    && let Some(child) = expression.named_child(0)
                {
                    expression = child;
                }
                if builtin
                    && index == 0
                    && self.text(function) == "bool"
                    && matches!(
                        expression.kind(),
                        "boolean_operator" | "conditional_expression"
                    )
                {
                    let mut condition = self.truth_test(expression, bindings.clone(), depth);
                    dependence = dependence.max(condition.loop_origin);
                    join_branches(&mut condition.when_true, condition.when_false);
                    if let Some(exit) = condition.when_true {
                        *bindings = exit;
                    }
                    continue;
                }
                let value = if consumes_generator
                    && index == 0
                    && expression.kind() == "generator_expression"
                {
                    self.comprehension(expression, bindings, depth)
                } else {
                    self.visit(argument, bindings, depth)
                };
                dependence = dependence.max(value.loop_origin);
                if builtin && index == 0 {
                    self.evaluate(node, argument, value, bindings, self.text(function));
                }
            }
        }
        let Some(method) = function
            .child_by_field_name("attribute")
            .map(|n| self.text(n))
        else {
            return Value::depending_on(dependence);
        };
        let mut result = Value::depending_on(dependence);
        if receiver.kind == Kind::AppRegistry && method == "get_model" {
            result.kind = Kind::Model(Confidence::High);
            return result;
        }
        let Some(confidence) = receiver.queryset() else {
            return result;
        };
        if queryset_chain(method) {
            result.kind = Kind::QuerySet(confidence);
            result.queryset_site = Some(node.id());
        } else if matches!(method, "iterator" | "aiterator") {
            result.kind = Kind::QueryIterator(confidence);
            result.queryset_site = Some(node.id());
        } else if query_method(method)
            && (!is_async_method(method) || directly_awaited(node))
            && !(matches!(receiver.kind, Kind::CachedQuerySet(_))
                && matches!(
                    method,
                    "count" | "acount" | "exists" | "aexists" | "contains" | "acontains"
                ))
        {
            self.report(node, confidence, dependence, method, receiver);
        }
        if result.queryset_site.is_some()
            && let Output::Reads(sites) = &mut self.output
        {
            sites.record(node, receiver.queryset_site, false);
        }
        result
    }

    fn subscript(&mut self, node: Node<'_>, bindings: &mut Bindings<'src>, depth: usize) -> Value {
        let receiver = self.field(node, "value", bindings, depth);
        let mut cursor = node.walk();
        let mut parts = node.children_by_field_name("subscript", &mut cursor);
        let Some(index) = parts.next() else {
            return Value::default();
        };
        let mut result = Value::depending_on(
            receiver
                .loop_origin
                .max(self.visit(index, bindings, depth).loop_origin),
        );
        for extra in parts {
            result.loop_origin = result
                .loop_origin
                .max(self.visit(extra, bindings, depth).loop_origin);
        }
        if let Kind::QuerySet(confidence) = receiver.kind {
            // A comma makes a tuple index, including a one-element tuple.
            if node
                .children(&mut node.walk())
                .any(|part| part.kind() == ",")
            {
                return result;
            }
            if index.kind() == "slice" {
                let [start, stop, step] = slice_parts(index);
                let start = start
                    .filter(|bound| unparenthesized(*bound).kind() != "none")
                    .map_or(Some(0), |bound| self.literal_index(bound));
                let stop = stop.and_then(|bound| self.literal_index(bound));
                if start.is_some_and(|start| start < 0) || stop.is_some_and(|stop| stop < 0) {
                    return result;
                }
                if step.is_some_and(|step| self.literal_truth(step) != Some(false)) {
                    if !start.zip(stop).is_some_and(|(start, stop)| stop <= start) {
                        self.report(node, confidence, result.loop_origin, "indexing", receiver);
                    }
                } else {
                    result.kind = receiver.kind;
                    result.queryset_site = Some(node.id());
                    if let Output::Reads(sites) = &mut self.output {
                        sites.record(node, receiver.queryset_site, false);
                    }
                }
            } else if self.is_query_integer_index(index) {
                self.report(node, confidence, result.loop_origin, "indexing", receiver);
            }
        }
        result
    }

    fn evaluate(
        &mut self,
        node: Node<'_>,
        queryset: Node<'_>,
        value: Value,
        bindings: &mut Bindings<'src>,
        operation: &str,
    ) {
        match value.kind {
            Kind::QuerySet(confidence) if operation != "next" => {
                self.report(node, confidence, value.loop_origin, operation, value);
                if let Some(site) = value.queryset_site {
                    for alias in bindings
                        .values_mut()
                        .filter(|binding| binding.queryset_site == Some(site))
                    {
                        alias.kind = Kind::CachedQuerySet(confidence);
                    }
                }
                let mut name = unparenthesized(queryset);
                if name.kind() == "named_expression"
                    && let Some(target) = name.child_by_field_name("name")
                {
                    name = target;
                }
                if name.kind() == "identifier" {
                    bindings.insert(
                        self.text(name),
                        Value {
                            kind: Kind::CachedQuerySet(confidence),
                            ..value
                        },
                    );
                }
            }
            Kind::QueryIterator(confidence)
                if matches!(
                    operation,
                    "iteration"
                        | "membership test"
                        | "list"
                        | "tuple"
                        | "set"
                        | "sorted"
                        | "next"
                        | "any"
                        | "all"
                        | "sum"
                ) =>
            {
                self.report(node, confidence, value.loop_origin, operation, value);
            }
            _ => {}
        }
    }

    fn report(
        &mut self,
        node: Node<'_>,
        confidence: Confidence,
        loop_origin: Option<LoopOrigin>,
        operation: &str,
        receiver: Value,
    ) {
        if node.has_error() {
            return;
        }
        let (path, findings) = match &mut self.output {
            Output::Reads(sites) => {
                let site = if node.kind() == "subscript" && operation == "indexing" {
                    node.child_by_field_name("value")
                        .map(unparenthesized)
                        .unwrap_or(node)
                } else {
                    node
                };
                if site.kind() == "call" && (!query_method(operation) || read_method(operation)) {
                    sites.record(site, receiver.queryset_site, true);
                }
                return;
            }
            Output::Diagnostics(path, findings) => (path, findings),
        };
        let Some(loop_origin) = loop_origin else {
            return;
        };
        let line = loop_origin.line;
        let point = node.start_position();
        findings.push(diagnostic(
            path,
            point.row + 1,
            point.column + 1,
            RULE,
            confidence,
            format!("Django QuerySet {operation} depends on the loop item from line {line} and can query the database on each iteration."),
        ));
    }
}

fn merge_bindings<'src>(bindings: &mut Bindings<'src>, other: &Bindings<'src>) {
    for (name, value) in bindings.iter_mut() {
        *value = value.merge(other.get(name).copied().unwrap_or_default());
    }
    for name in other.keys() {
        bindings.entry(name).or_default();
    }
}

fn exits_block(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "return_statement" | "raise_statement" | "break_statement" | "continue_statement"
    )
}

fn join_branches<'src>(into: &mut Option<Bindings<'src>>, branch: Option<Bindings<'src>>) {
    if let Some(branch) = branch {
        if let Some(into) = into {
            merge_bindings(into, &branch);
        } else {
            *into = Some(branch);
        }
    }
}

fn boolean_operands(node: Node<'_>) -> Option<(Node<'_>, bool, Node<'_>)> {
    if node.kind() != "boolean_operator" {
        return None;
    }
    let left = node.child_by_field_name("left")?;
    let right = node.child_by_field_name("right")?;
    let and = node.child_by_field_name("operator")?.kind() == "and";
    Some((left, and, right))
}

fn conditional_operands(node: Node<'_>) -> Option<(Node<'_>, Node<'_>, Node<'_>)> {
    if node.kind() != "conditional_expression" {
        return None;
    }
    let mut cursor = node.walk();
    let mut operands = node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    Some((operands.next()?, operands.next()?, operands.next()?))
}

fn unparenthesized(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let mut cursor = node.walk();
        let Some(inner) = node
            .named_children(&mut cursor)
            .find(|child| !child.is_extra())
        else {
            break;
        };
        node = inner;
    }
    node
}

fn unwrap_numeric_sign(mut node: Node<'_>) -> Option<(bool, Node<'_>)> {
    let mut negative = false;
    loop {
        node = unparenthesized(node);
        if node.kind() != "unary_operator" {
            return Some((negative, node));
        }
        match node.child_by_field_name("operator")?.kind() {
            "-" => negative = !negative,
            "+" => {}
            _ => return None,
        }
        node = node.child_by_field_name("argument")?;
    }
}

fn integer_digits(text: &str) -> (&str, u32) {
    match text.as_bytes().get(..2) {
        Some(b"0x" | b"0X") => (&text[2..], 16),
        Some(b"0o" | b"0O") => (&text[2..], 8),
        Some(b"0b" | b"0B") => (&text[2..], 2),
        _ => (text, 10),
    }
}

fn slice_parts(slice: Node<'_>) -> [Option<Node<'_>>; 3] {
    let mut parts = [None; 3];
    let mut slot = 0;
    for child in slice.children(&mut slice.walk()) {
        if child.kind() == ":" {
            slot += 1;
        } else if child.is_named()
            && !child.is_extra()
            && let Some(part) = parts.get_mut(slot)
        {
            *part = Some(child);
        }
    }
    parts
}

pub(super) fn literal_iterable_count(loop_node: Node<'_>) -> Option<usize> {
    let right = loop_node.child_by_field_name("right")?;
    if !matches!(
        right.kind(),
        "tuple" | "list" | "set" | "dictionary" | "expression_list"
    ) {
        return None;
    }
    let mut cursor = right.walk();
    let mut entries = right.named_children(&mut cursor).filter(|n| !n.is_extra());
    match entries.next() {
        None => Some(0),
        Some(first)
            if !matches!(
                first.kind(),
                "list_splat" | "dictionary_splat" | "parenthesized_list_splat"
            ) && entries.next().is_none() =>
        {
            Some(1)
        }
        _ => None,
    }
}

fn can_repeat(loop_node: Node<'_>) -> bool {
    loop_can_repeat(loop_node, None)
}

pub(super) fn can_repeat_at(loop_node: Node<'_>, site: Node<'_>) -> bool {
    loop_can_repeat(loop_node, Some(site))
}

fn loop_can_repeat(loop_node: Node<'_>, site: Option<Node<'_>>) -> bool {
    let Some(body) = loop_node.child_by_field_name("body") else {
        return false;
    };
    let mut cursor = body.walk();
    let Some(exit) = body
        .named_children(&mut cursor)
        .find(|child| exits_block(*child))
    else {
        return true;
    };
    if site.is_some_and(|site| site.end_byte() > exit.start_byte()) {
        return false;
    }
    if exit.kind() == "continue_statement" {
        return true;
    }
    // A continue in an earlier branch can bypass the unconditional exit.
    let mut pending: Vec<_> = body
        .named_children(&mut cursor)
        .take_while(|child| *child != exit)
        .collect();
    while let Some(node) = pending.pop() {
        if site.is_some_and(|site| node.end_byte() <= site.end_byte()) {
            continue;
        }
        if matches!(node.kind(), "if_statement" | "elif_clause")
            && let Some(branch) = site.and_then(|site| {
                node.named_children(&mut node.walk()).find(|child| {
                    matches!(child.kind(), "block" | "elif_clause" | "else_clause")
                        && child.start_byte() <= site.start_byte()
                        && site.end_byte() <= child.end_byte()
                })
            })
        {
            pending.push(branch);
            continue;
        }
        match node.kind() {
            "continue_statement" => return true,
            "function_definition" | "class_definition" | "for_statement" | "while_statement" => {}
            _ => pending.extend(node.named_children(&mut node.walk())),
        }
    }
    false
}

fn model_name(name: &str) -> bool {
    name.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
}

fn is_models_module(module: &str) -> bool {
    module
        .trim_start_matches('.')
        .split('.')
        .any(|part| part == "models")
}

fn directly_awaited(node: Node<'_>) -> bool {
    let mut parent = node.parent();
    while let Some(node) = parent {
        if node.kind() != "parenthesized_expression" {
            return node.kind() == "await";
        }
        parent = node.parent();
    }
    false
}

fn is_async_method(method: &str) -> bool {
    method.starts_with('a') && method != "aggregate"
}

fn read_method(method: &str) -> bool {
    matches!(
        method,
        "get"
            | "aget"
            | "count"
            | "acount"
            | "exists"
            | "aexists"
            | "contains"
            | "acontains"
            | "aggregate"
            | "aaggregate"
            | "earliest"
            | "aearliest"
            | "latest"
            | "alatest"
            | "first"
            | "afirst"
            | "last"
            | "alast"
    )
}

fn query_method(method: &str) -> bool {
    read_method(method)
        || matches!(
            method,
            "in_bulk"
                | "ain_bulk"
                | "create"
                | "acreate"
                | "get_or_create"
                | "aget_or_create"
                | "update_or_create"
                | "aupdate_or_create"
                | "update"
                | "aupdate"
                | "delete"
                | "adelete"
                | "bulk_create"
                | "abulk_create"
                | "bulk_update"
                | "abulk_update"
        )
}

fn queryset_chain(method: &str) -> bool {
    matches!(
        method,
        "all"
            | "filter"
            | "exclude"
            | "order_by"
            | "annotate"
            | "alias"
            | "distinct"
            | "select_related"
            | "prefetch_related"
            | "only"
            | "defer"
            | "reverse"
            | "using"
            | "values"
            | "values_list"
            | "select_for_update"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_python(source: &str) -> Vec<Diag> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_python::LANGUAGE))
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        scan(
            tree.root_node(),
            source.as_bytes(),
            Path::new("views.py"),
            "python",
        )
    }

    fn lines(findings: &[Diag]) -> Vec<usize> {
        findings.iter().map(|finding| finding.line).collect()
    }

    #[test]
    fn reports_terminal_queries_through_queryset_and_key_aliases() {
        let source = r#"from django.db import models as orm

class Order(orm.Model):
    pass

def count_orders(users):
    orders = Order.objects.all()
    for user, name in users:
        key = str(user.pk)
        same_orders = orders
        candidates = same_orders.filter(owner_id=key)
        candidates.exists()
        Order.objects.get(pk=key)
"#;
        let findings = scan_python(source);
        assert_eq!(lines(&findings), [12, 13]);
        assert_eq!(findings[0].col, 9);
        assert!(findings.iter().all(|finding| {
            finding.id == RULE
                && finding.path == "views.py"
                && finding.confidence == Some(Confidence::High)
                && finding.message.as_ref().unwrap().contains("line 8")
        }));
    }

    #[test]
    fn recognizes_models_from_the_registered_django_model_factory() {
        let source = r#"from django.apps import apps as registry
import django.apps as django_apps
from services import apps

def query(rows):
    model = registry.get_model("catalog", "Item")
    for row in rows:
        model.objects.get(pk=row.id)
        django_apps.apps.get_model("catalog.Item")._default_manager.filter(pk=row.id).exists()
        apps.get_model("catalog.Item").objects.get(pk=row.id)
        model.objects.filter(pk=row.id)

def shadowed(registry, rows):
    model = registry.get_model("catalog.Item")
    for row in rows:
        model.objects.get(pk=row.id)
"#;
        let findings = scan_python(source);
        assert_eq!(lines(&findings), [8, 9]);
        assert!(
            findings
                .iter()
                .all(|finding| finding.confidence == Some(Confidence::High))
        );
    }

    #[test]
    fn evaluates_nested_iterables_comprehensions_and_indexes() {
        let source = r#"from .models import (Invoice as Bill, Customer)

def invoices():
    for customer in Customer.objects.all():
        for invoice in Bill.objects.filter(customer_id=customer.pk).iterator():
            show(invoice)
        list(Bill.objects.filter(customer=customer))
        if Bill.objects.filter(customer=customer):
            show(customer)
        Bill.objects.filter(customer=customer)[0]
        Bill.objects.filter(customer=customer)[:10]
        Bill.objects.filter(customer=customer)[::2]
    return [Bill.objects.get(pk=customer.pk) for customer in Customer.objects.all()]
"#;
        let findings = scan_python(source);
        assert_eq!(lines(&findings), [5, 7, 8, 10, 12, 13]);
        assert!(
            findings
                .iter()
                .all(|finding| finding.confidence == Some(Confidence::Medium))
        );
    }

    #[test]
    fn awaits_async_terminals_and_checks_comprehension_filters() {
        let source = r#"import shop.models as db

async def invoices(customer_ids):
    rows = []
    for pk in customer_ids:
        rows.append(await (db.Invoice.objects.aget(pk=pk)))
        db.Invoice.objects.aget(pk=pk)
    return {pk: px for pk in customer_ids if (px := db.Invoice.objects.get(pk=pk))}
"#;
        assert_eq!(lines(&scan_python(source)), [6, 8]);
    }

    #[test]
    fn eager_builtin_consumers_evaluate_generator_bodies() {
        let findings = scan_python(
            "\
from app.models import User\n\
def review(ids):\n    \
    list(User.objects.filter(id=i).exists() for i in ids)\n    \
    sorted((User.objects.filter(id=i).count() for i in ids), reverse=True)\n    \
    any(User.objects.filter(id=i).exists() for i in ids)\n    \
    deferred = (User.objects.filter(id=i).exists() for i in ids)\n    \
    iter(User.objects.filter(id=i).exists() for i in ids)\n    \
    bool(User.objects.filter(id=i).exists() for i in ids)\n\
def shadowed(ids, list):\n    \
    list(User.objects.filter(id=i).exists() for i in ids)",
        );
        assert_eq!(lines(&findings), [3, 4, 5], "{findings:?}");
    }

    #[test]
    fn ignores_lazy_construction_unrelated_calls_and_invariant_arguments() {
        let source = r#"from .models import User
from services import Registry

def batch(ids, cached):
    queryset = User.objects.filter(pk__in=ids).prefetch_related("groups")
    users = list(queryset)
    for pk in ids:
        pending = User.objects.filter(pk=pk)
        pending.select_related("owner")
        pending.iterator()
        pending.none().count()
        Registry.objects.get(pk=pk)
        cached.get(pk)
        User.objects.get(pk=10)
        User.objects.get(pk=users[0].pk)
        User.objects.get(pk=10, key="pk")
        pk = 7
        User.objects.get(pk=pk)
"#;
        assert!(scan_python(source).is_empty());
    }

    #[test]
    fn ignores_nested_deferred_bodies_that_do_not_loop_and_single_pass_loops() {
        let source = r#"from shop.models import User

def no_repeat(ids):
    for pk in [1]:
        User.objects.get(pk=pk)
    for pk in ids:
        return User.objects.get(pk=pk)

def deferred(ids):
    for pk in ids:
        def query():
            return User.objects.get(pk=pk)
        query_later = lambda: User.objects.get(pk=pk)
        deferred_rows = (User.objects.get(pk=i) for i in ids)
    else:
        User.objects.get(pk=pk)
"#;
        assert!(scan_python(source).is_empty());
    }

    #[test]
    fn skips_shadowed_models_and_retains_evaluated_queryset_cache() {
        let source = r#"from .models import User

def unrelated(User, rows):
    for row in rows:
        User.objects.get(pk=row.id)

def cache(rows):
    for row in rows:
        query = User.objects.filter(pk=row.id)
        list(query)
        len(query)
        query.count()
        query.exists()
        query.get()
        query = []
        len(query)
"#;
        assert_eq!(lines(&scan_python(source)), [10, 14]);
    }

    #[test]
    fn follows_short_circuit_truth_tests_and_queryset_caches() {
        let source = r#"from django.db import models

class Widget(models.Model):
    pass

def review(ids, enabled):
    for pk in ids:
        if Widget.objects.filter(pk=pk) and enabled:  # query
            pass
        if enabled and Widget.objects.filter(pk=pk):  # query
            pass
        if False and Widget.objects.filter(pk=pk).exists():
            pass
        elif True or Widget.objects.filter(pk=pk).exists():
            pass
        else:
            Widget.objects.filter(pk=pk).exists()
        enabled and Widget.objects.filter(pk=pk)
        Widget.objects.filter(pk=pk) or enabled  # query
        query = Widget.objects.filter(pk=pk)
        if query and query.exists():  # query
            query.count()
        query.count()
        query = Widget.objects.filter(pk=pk)
        if enabled and (
            # Django populates the cache when the queryset is tested.
            query  # query
        ):
            query.count()
        len(query)  # query
        [1 if Widget.objects.filter(pk=pk) else 0]  # query
        bool(enabled and Widget.objects.filter(pk=pk))  # query
"#;
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter_map(|(i, line)| line.ends_with("# query").then_some(i + 1))
            .collect();
        assert_eq!(lines(&scan_python(source)), expected);
    }

    #[test]
    fn evaluates_querysets_when_consumed_and_keeps_falsy_slice_steps_lazy() {
        let source = r#"from app.models import Widget

def review(ids, widget):
    for pk in ids:
        lazy = Widget.objects.filter(pk=pk)[::]
        lazy.count()
        bounded = Widget.objects.filter(pk=pk)[:2:None]
        bool(bounded)
        Widget.objects.filter(pk=pk)[::0]
        Widget.objects.filter(pk=pk)[::False]
        Widget.objects.filter(pk=pk)[::-1]
        Widget.objects.filter(pk=pk)[::2]
        widget in Widget.objects.filter(pk=pk)
        widget not in Widget.objects.filter(pk=pk)
        next(Widget.objects.filter(pk=pk).iterator(), None)
"#;
        assert_eq!(lines(&scan_python(source)), [6, 8, 11, 12, 13, 14, 15]);
    }

    #[test]
    fn shares_queryset_caches_across_aliases_and_keeps_clones_independent() {
        let source = r#"from app.models import Widget

def review(ids):
    for pk in ids:
        if (query := Widget.objects.filter(pk=pk)) and query.exists():
            query.count()
        len(query)
        query = Widget.objects.filter(pk=pk)
        alias = query
        bool(alias)
        query.count()
        bool(query.all())
        query = Widget.objects.filter(pk=pk)
        sliced = query[::]
        bool(sliced)
        query.count()
"#;
        assert_eq!(lines(&scan_python(source)), [5, 10, 12, 15, 16]);
    }

    #[test]
    fn respects_literal_operand_values_and_invalid_queryset_indexes() {
        let source = r#"from app.models import Widget

def review(ids, enabled):
    for pk in ids:
        if 0j or Widget.objects.filter(pk=pk):
            pass
        if 0.0j and Widget.objects.filter(pk=pk).exists():
            pass
        Widget.objects.filter(pk=pk)[::(False or 0)]
        len(Widget.objects.filter(pk=pk) if enabled else Widget.objects.filter(pk=pk))
        list(True and Widget.objects.filter(pk=pk))
        assert Widget.objects.filter(pk=pk)
        Widget.objects.filter(pk=pk)[-1]
        Widget.objects.filter(pk=pk)[0,]
        Widget.objects.filter(pk=pk)[(0, 1)]
        Widget.objects.filter(pk=pk)[:0:2]
        Widget.objects.filter(pk=pk)[-1:3:2]
"#;
        assert_eq!(lines(&scan_python(source)), [5, 10, 11, 12]);
    }

    #[test]
    fn keeps_scope_boundaries_and_reachable_iterations() {
        let source = r#"from shop.models import User

def shadowed(ids):
    for pk in ids:
        if False:
            User.objects.get(pk=pk)
        for pk in [7]:
            User.objects.get(pk=pk)
        with temp_registry() as User:
            User.objects.get(pk=pk)

def batched(ids, enabled):
    for pk in ids:
        for unused in []:
            User.objects.get(pk=pk)
        if enabled:
            count = pk
        else:
            count = 1
        User.objects.get(pk=count)

def can_retry(ids, skip):
    for pk in ids:
        User.objects.exists()
        User.objects.get(pk=pk)
        if skip:
            continue
        break
    for pk in ids:
        if skip:
            emit(pk)
        return User.objects.get(pk=pk)
"#;
        assert_eq!(lines(&scan_python(source)), [25]);
    }

    #[test]
    fn recovers_from_a_broken_expression_without_reporting_it() {
        let source = r#"from .models import User

def batch(ids):
    for pk in ids:
        User.objects.get(pk=pk + )
        User.objects.get(pk=pk)

other = "unrelated"
"#;
        assert_eq!(lines(&scan_python(source)), [6]);
    }
}
