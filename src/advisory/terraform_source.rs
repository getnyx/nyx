//! Static review of the native Terraform configuration in the scan scope.

use std::{
    borrow::Cow,
    cell::RefCell,
    collections::{BTreeMap, HashMap, HashSet},
    hash::{Hash, Hasher},
    path::{Component, Path, PathBuf},
};

use hcl_edit::{
    Span,
    expr::{BinaryOperator, Expression, FuncCall, TraversalOperator, UnaryOperator},
    structure::{Attribute, Block, Body},
};

use crate::{commands::scan::Diag, evidence::Confidence};

use super::diagnostic;

const RDS_BACKUPS_DISABLED: &str = "terraform.reliability.rds_backups_disabled";
const DYNAMODB_PITR_DISABLED: &str = "terraform.reliability.dynamodb_pitr_disabled";
const EBS_GP2: &str = "terraform.cost.ebs_gp2";

pub(super) fn scan(files: &[(&Path, &str)]) -> Vec<Diag> {
    let mut modules: BTreeMap<PathBuf, Module<'_>> = BTreeMap::new();
    let mut files = files.to_vec();
    files.sort_unstable_by_key(|(path, _)| *path);
    files.dedup_by_key(|(path, _)| *path);
    for (path, source) in files {
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if name.starts_with('.') || !(name.ends_with(".tf") || name.ends_with(".tf.json")) {
            continue;
        }
        let directory = normalize(path.parent().unwrap_or_else(|| Path::new("")));
        let module = modules.entry(directory).or_default();
        if name.ends_with(".tf.json") {
            module.incomplete = true;
            continue;
        }
        if name == "override.tf" || name.ends_with("_override.tf") {
            module.incomplete = true;
        }
        if let Ok(body) = source.parse::<Body>() {
            let line_starts = std::iter::once(0)
                .chain(source.match_indices('\n').map(|(offset, _)| offset + 1))
                .collect();
            module.files.push(SourceFile {
                path,
                line_starts,
                body,
            });
        } else {
            module.incomplete = true;
        }
    }

    // A referenced directory is analyzed in the scope of its callers, even if
    // all known calls have zero instances or pass inputs that cannot be resolved.
    let children: HashSet<_> = modules
        .iter()
        .flat_map(|(directory, module)| {
            module
                .blocks("module")
                .filter_map(move |(_, call)| local_source(directory, call))
        })
        .collect();

    let mut review = Review {
        modules: &modules,
        findings: BTreeMap::new(),
        visited: HashMap::new(),
    };
    for directory in modules.keys().filter(|dir| !children.contains(*dir)) {
        review.visit(directory, Inputs::new(), false, &mut Vec::new(), "");
    }
    review.findings.into_values().collect()
}

struct SourceFile<'a> {
    path: &'a Path,
    line_starts: Vec<usize>,
    body: Body,
}

impl SourceFile<'_> {
    fn location(&self, attr: &Attribute) -> Option<(usize, usize)> {
        let offset = attr.key.span()?.start;
        let line = self.line_starts.partition_point(|start| *start <= offset);
        Some((line, offset - self.line_starts[line - 1] + 1))
    }
}

#[derive(Default)]
struct Module<'a> {
    files: Vec<SourceFile<'a>>,
    incomplete: bool,
}

impl<'a> Module<'a> {
    fn blocks<'b>(
        &'b self,
        name: &'b str,
    ) -> impl Iterator<Item = (&'b SourceFile<'a>, &'b Block)> {
        self.files
            .iter()
            .flat_map(move |file| file.body.get_blocks(name).map(move |block| (file, block)))
    }

    fn uses_short_circuit_logic(&self) -> bool {
        self.blocks("terraform")
            .filter(|(_, block)| !block.is_labeled())
            .filter_map(|(_, block)| block.body.get_attribute("required_version"))
            .filter_map(|attribute| attribute.value.as_str())
            .any(requires_terraform_1_12)
    }
}

fn requires_terraform_1_12(constraints: &str) -> bool {
    // A plain numeric lower bound in the conjunction suffices to prove the
    // behavior. The same Terraform version runs the root and its local modules.
    constraints.split(',').any(|clause| {
        let clause = clause.trim();
        let version = clause
            .strip_prefix(">=")
            .or_else(|| clause.strip_prefix('>'))
            .or_else(|| clause.strip_prefix('='))
            .or_else(|| clause.strip_prefix("~>"))
            .unwrap_or(clause);
        let mut parts = version.trim().split('.');
        let part = |text: &str| {
            text.bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| text.parse::<u64>().ok())
                .flatten()
        };
        let major = parts.next().and_then(part);
        let minor = parts.next().map_or(Some(0), part);
        let patch = parts.next().map_or(Some(0), part);
        matches!(
            (major, minor, patch, parts.next()),
            (Some(major), Some(minor), Some(_), None) if (major, minor) >= (1, 12)
        )
    })
}

fn normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => (),
            Component::ParentDir
                if matches!(
                    normalized.components().next_back(),
                    Some(Component::Normal(_))
                ) =>
            {
                normalized.pop();
            }
            Component::ParentDir if normalized.has_root() => (),
            _ => normalized.push(component.as_os_str()),
        }
    }
    normalized
}

fn local_source(directory: &Path, call: &Block) -> Option<PathBuf> {
    let [_] = call.labels.as_slice() else {
        return None;
    };
    let source = call.body.get_attribute("source")?.value.as_str()?;
    (source.starts_with("./") || source.starts_with("../"))
        .then(|| normalize(&directory.join(source)))
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Value<'a> {
    Null(Option<ValueKind>),
    NullCollection(CollectionConstraint<'a>),
    Bool(bool),
    Number(u64),
    NegativeNumber(u64),
    OtherNumber,
    String(Cow<'a, str>),
    OtherNumericString,
    Map { nonempty: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ValueKind {
    Bool,
    Number,
    String,
    Collection,
}

#[derive(Clone, Copy, Debug, Eq)]
struct CollectionConstraint<'a>(&'a FuncCall);

impl PartialEq for CollectionConstraint<'_> {
    fn eq(&self, other: &Self) -> bool {
        same_constraint_call(self.0, other.0, 32)
    }
}

impl Hash for CollectionConstraint<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.name.name.as_str().hash(state);
        self.0.args.len().hash(state);
    }
}

fn same_constraint_call(left: &FuncCall, right: &FuncCall, depth: usize) -> bool {
    left.name == right.name
        && left.args.expand_final() == right.args.expand_final()
        && left.args.len() == right.args.len()
        && left
            .args
            .iter()
            .zip(right.args.iter())
            .all(|(left, right)| same_constraint_expression(left, right, depth))
}

fn same_constraint_expression(left: &Expression, right: &Expression, depth: usize) -> bool {
    let Some(depth) = depth.checked_sub(1) else {
        return left == right;
    };
    match (left, right) {
        (Expression::FuncCall(left), Expression::FuncCall(right)) => {
            same_constraint_call(left, right, depth)
        }
        (Expression::Object(left), Expression::Object(right)) => {
            left.len() == right.len()
                && left.iter().all(|(key, left)| {
                    right.get(key).is_some_and(|right| {
                        same_constraint_expression(left.expr(), right.expr(), depth)
                    })
                })
        }
        (Expression::Array(left), Expression::Array(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right.iter())
                    .all(|(left, right)| same_constraint_expression(left, right, depth))
        }
        _ => left == right,
    }
}

impl Value<'_> {
    fn kind(&self) -> Option<ValueKind> {
        match self {
            Self::Null(kind) => *kind,
            Self::Bool(_) => Some(ValueKind::Bool),
            Self::Number(_) | Self::NegativeNumber(_) | Self::OtherNumber => {
                Some(ValueKind::Number)
            }
            Self::String(_) | Self::OtherNumericString => Some(ValueKind::String),
            Self::NullCollection(_) | Self::Map { .. } => Some(ValueKind::Collection),
        }
    }

    fn is_null(&self) -> bool {
        matches!(self, Self::Null(_) | Self::NullCollection(_))
    }

    fn equals(&self, other: &Self) -> Option<bool> {
        match (self, other) {
            (left, right) if left.is_null() || right.is_null() => {
                Some(left.is_null() && right.is_null())
            }
            (Self::Map { .. }, Self::Map { .. }) => None,
            (Self::OtherNumber | Self::OtherNumericString, _)
            | (_, Self::OtherNumber | Self::OtherNumericString) => {
                (self.kind() != other.kind()).then_some(false)
            }
            (Self::NegativeNumber(0), Self::Number(0))
            | (Self::Number(0), Self::NegativeNumber(0)) => Some(true),
            // Terraform compares normalized Unicode strings. Distinct non-ASCII
            // byte strings may still compare equal there.
            (Self::String(left), Self::String(right))
                if left != right && (!left.is_ascii() || !right.is_ascii()) =>
            {
                None
            }
            _ => Some(self == other),
        }
    }

    fn number(&self) -> Option<u64> {
        match self {
            Self::Number(value) => Some(*value),
            Self::NegativeNumber(0) => Some(0),
            Self::String(value) => number_value(value).ok()?.number(),
            _ => None,
        }
    }

    fn boolean(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            Self::String(value) => match value.as_ref() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }

    fn negated(self) -> Option<Self> {
        match self {
            Self::Number(value) => Some(Self::NegativeNumber(value)),
            Self::NegativeNumber(value) => Some(Self::Number(value)),
            Self::OtherNumber => Some(Self::OtherNumber),
            _ => None,
        }
    }

    fn convert(self, kind: Option<ValueKind>) -> Option<Self> {
        if self.kind() == kind {
            return Some(self);
        }
        if self.is_null() {
            return match (self.kind(), kind) {
                (None, _)
                | (Some(ValueKind::Bool | ValueKind::Number), Some(ValueKind::String))
                | (Some(ValueKind::String), Some(ValueKind::Bool | ValueKind::Number)) => {
                    Some(Self::Null(kind))
                }
                _ => None,
            };
        }
        match kind? {
            ValueKind::Bool => self.boolean().map(Self::Bool),
            ValueKind::Number => match self {
                Self::String(value) => number_value(&value).ok(),
                Self::OtherNumericString => Some(Self::OtherNumber),
                _ => None,
            },
            ValueKind::String => match self {
                Self::Bool(value) => Some(Self::String(Cow::Borrowed(if value {
                    "true"
                } else {
                    "false"
                }))),
                Self::Number(value) => Some(Self::String(Cow::Owned(value.to_string()))),
                Self::NegativeNumber(value) => Some(Self::String(Cow::Owned(format!("-{value}")))),
                Self::OtherNumber => Some(Self::OtherNumericString),
                _ => None,
            },
            ValueKind::Collection => None,
        }
    }
}

fn common_scalar_type(
    kinds: impl IntoIterator<Item = Option<ValueKind>>,
) -> Option<Option<ValueKind>> {
    let mut has_bool = false;
    let mut has_number = false;
    let mut has_string = false;
    for kind in kinds.into_iter().flatten() {
        match kind {
            ValueKind::Bool => has_bool = true,
            ValueKind::Number => has_number = true,
            ValueKind::String => has_string = true,
            ValueKind::Collection => return None,
        }
    }
    match (has_string, has_number, has_bool) {
        (true, _, _) => Some(Some(ValueKind::String)),
        (false, true, false) => Some(Some(ValueKind::Number)),
        (false, false, true) => Some(Some(ValueKind::Bool)),
        (false, false, false) => Some(None),
        (false, true, true) => None,
    }
}

#[derive(Clone, Copy)]
enum Builtin {
    Coalesce,
    Convert(ValueKind),
}

fn builtin(call: &FuncCall) -> Option<Builtin> {
    if call.name.is_namespaced() || call.args.expand_final() {
        return None;
    }
    match call.name.name.as_str() {
        "coalesce" => Some(Builtin::Coalesce),
        "tobool" if call.args.len() == 1 => Some(Builtin::Convert(ValueKind::Bool)),
        "tonumber" if call.args.len() == 1 => Some(Builtin::Convert(ValueKind::Number)),
        "tostring" if call.args.len() == 1 => Some(Builtin::Convert(ValueKind::String)),
        _ => None,
    }
}

type Inputs<'a> = BTreeMap<&'a str, Value<'a>>;

struct Scope<'a> {
    locals: HashMap<&'a str, Option<&'a Expression>>,
    local_values: RefCell<HashMap<(&'a str, usize), Option<Value<'a>>>>,
    inputs: Inputs<'a>,
    short_circuit_logic: bool,
}

impl<'a> Scope<'a> {
    fn new(module: &'a Module<'_>, inputs: Inputs<'a>, short_circuit_logic: bool) -> Self {
        let mut locals = HashMap::new();
        for (_, block) in module
            .blocks("locals")
            .filter(|(_, block)| !block.is_labeled())
        {
            for attr in block.body.attributes() {
                locals
                    .entry(attr.key.as_str())
                    .and_modify(|value| *value = None)
                    .or_insert(Some(&attr.value));
            }
        }
        Self {
            locals,
            local_values: RefCell::new(HashMap::new()),
            inputs,
            short_circuit_logic,
        }
    }

    fn local_value(&self, name: &'a str, depth: usize) -> Option<Value<'a>> {
        let key = (name, depth);
        if let Some(result) = self.local_values.borrow().get(&key) {
            return result.clone();
        }
        let result = self
            .locals
            .get(name)
            .and_then(|value| self.value((*value)?, depth));
        self.local_values.borrow_mut().insert(key, result.clone());
        result
    }

    fn value(&self, expr: &'a Expression, depth: usize) -> Option<Value<'a>> {
        let depth = depth.checked_sub(1)?;
        match expr {
            Expression::Parenthesis(inner) => self.value(inner.inner(), depth),
            Expression::Traversal(traversal) => {
                let root = traversal.expr.as_variable()?.as_str();
                let [operator] = traversal.operators.as_slice() else {
                    return None;
                };
                let TraversalOperator::GetAttr(name) = operator.value() else {
                    return None;
                };
                match root {
                    "var" => self.inputs.get(name.as_str()).cloned(),
                    "local" => self.local_value(name.as_str(), depth),
                    _ => None,
                }
            }
            Expression::UnaryOp(operation) => {
                let value = self.value(&operation.expr, depth)?;
                match operation.operator.value() {
                    UnaryOperator::Not => Some(Value::Bool(!value.boolean()?)),
                    UnaryOperator::Neg => value.convert(Some(ValueKind::Number))?.negated(),
                }
            }
            Expression::BinaryOp(operation) => match operation.operator.value() {
                BinaryOperator::And | BinaryOperator::Or => self.logic(
                    &operation.lhs_expr,
                    &operation.rhs_expr,
                    *operation.operator.value() == BinaryOperator::Or,
                    depth,
                ),
                BinaryOperator::Eq | BinaryOperator::NotEq => {
                    let left = self.value(&operation.lhs_expr, depth)?;
                    let right = self.value(&operation.rhs_expr, depth)?;
                    let equal = left.equals(&right)?;
                    Some(Value::Bool(
                        equal == (*operation.operator.value() == BinaryOperator::Eq),
                    ))
                }
                _ => None,
            },
            Expression::Conditional(conditional) => {
                let condition = self.value(&conditional.cond_expr, depth)?.boolean()?;
                // Terraform unifies the types of both branches before selecting a value.
                let (selected, other) = if condition {
                    (&conditional.true_expr, &conditional.false_expr)
                } else {
                    (&conditional.false_expr, &conditional.true_expr)
                };
                let value = self.value(selected, depth)?;
                let other_kind = self
                    .branch_result(other, depth)?
                    .and_then(|value| value.kind());
                let kind = common_scalar_type([value.kind(), other_kind])?;
                value.convert(kind)
            }
            Expression::FuncCall(call) => self.evaluate_builtin(call, depth)?,
            _ => literal(expr),
        }
    }

    fn logic(
        &self,
        left: &'a Expression,
        right: &'a Expression,
        is_or: bool,
        depth: usize,
    ) -> Option<Value<'a>> {
        let operand = |expr| {
            let result = self.branch_result(expr, depth)?;
            match result {
                Some(value) => match value.convert(Some(ValueKind::Bool))? {
                    Value::Bool(value) => Some(Some(value)),
                    Value::Null(_) if self.short_circuit_logic => Some((!is_or).then_some(false)),
                    _ => None,
                },
                None => self.short_circuit_logic.then_some(None),
            }
        };
        match (operand(left)?, operand(right)?) {
            (Some(left), Some(right)) => Some(Value::Bool(if is_or {
                left || right
            } else {
                left && right
            })),
            (Some(value), None) | (None, Some(value)) if value == is_or => Some(Value::Bool(value)),
            _ => None,
        }
    }

    fn branch_result(&self, expr: &'a Expression, depth: usize) -> Option<Option<Value<'a>>> {
        let child_depth = depth.checked_sub(1)?;
        match expr {
            Expression::Parenthesis(inner) => self.branch_result(inner.inner(), child_depth),
            Expression::FuncCall(call) => self.evaluate_builtin(call, child_depth),
            _ => self.value(expr, depth).map(Some),
        }
    }

    // The outer option represents evaluation we cannot prove. A known scalar
    // function failure has a dynamic result type in an unselected branch.
    fn evaluate_builtin(&self, call: &'a FuncCall, depth: usize) -> Option<Option<Value<'a>>> {
        match builtin(call)? {
            Builtin::Coalesce => self.coalesce(call, depth),
            Builtin::Convert(kind) => {
                let value = self.value(call.args.get(0)?, depth)?;
                match (&value, kind) {
                    (Value::String(text), ValueKind::Number) => match number_value(text) {
                        Ok(number) => Some(Some(number)),
                        Err(NumberError::Invalid) => Some(None),
                        Err(NumberError::Unsupported) => None,
                    },
                    (Value::OtherNumericString, ValueKind::Bool) => None,
                    _ => Some(value.convert(Some(kind))),
                }
            }
        }
    }

    fn coalesce(&self, call: &'a FuncCall, depth: usize) -> Option<Option<Value<'a>>> {
        let values = call
            .args
            .iter()
            .map(|argument| self.value(argument, depth))
            .collect::<Option<Vec<_>>>()?;
        if values
            .iter()
            .any(|value| value.kind() == Some(ValueKind::Collection))
        {
            return None;
        }
        let kind = common_scalar_type(values.iter().map(Value::kind)).or_else(|| {
            // An untyped null makes the dynamic type available as a fallback.
            values
                .iter()
                .any(|value| value.kind().is_none())
                .then_some(None)
        });
        let result = kind.and_then(|kind| {
            let value = values.into_iter().find(|value| {
                !value.is_null() && !matches!(value, Value::String(text) if text.is_empty())
            })?;
            match kind {
                Some(kind) => value.convert(Some(kind)),
                None => Some(value),
            }
        });
        Some(result)
    }

    fn attribute(&self, attr: &'a Attribute) -> Option<Value<'a>> {
        self.value(&attr.value, 32)
    }

    fn active(&self, block: &'a Block) -> bool {
        let count = block.body.get_attribute("count");
        let each = block.body.get_attribute("for_each");
        match (count, each) {
            (None, None) => true,
            (Some(count), None) => self
                .attribute(count)
                .and_then(|value| value.number())
                .is_some_and(|n| n > 0),
            (None, Some(each)) => {
                matches!(self.attribute(each), Some(Value::Map { nonempty: true }))
            }
            (Some(_), Some(_)) => false,
        }
    }

    fn child_inputs(&self, call: &'a Block, module: &'a Module<'_>) -> Inputs<'a> {
        let mut inputs = BTreeMap::new();
        let mut seen = HashSet::new();
        for (_, variable) in module.blocks("variable") {
            let [name] = variable.labels.as_slice() else {
                continue;
            };
            let name = name.as_str();
            if !seen.insert(name) {
                inputs.remove(name);
                continue;
            }
            if ["sensitive", "ephemeral"].iter().any(|key| {
                variable
                    .body
                    .get_attribute(key)
                    .is_some_and(|attr| literal(&attr.value) != Some(Value::Bool(false)))
            }) {
                continue;
            }
            let convert = |value| match variable.body.get_attribute("type") {
                None => Some(value),
                Some(attr) => typed_input(value, &attr.value),
            };
            let default = || {
                variable
                    .body
                    .get_attribute("default")
                    .and_then(|attr| literal(&attr.value))
                    .and_then(convert)
            };
            let value = match call.body.get_attribute(name) {
                // Terraform converts the argument before applying nullable defaults.
                Some(arg) => self.attribute(arg).and_then(convert),
                None => default(),
            };
            let Some(mut value) = value else {
                continue;
            };
            if value.is_null()
                && let Some(nullable) = variable.body.get_attribute("nullable")
            {
                match literal(&nullable.value) {
                    Some(Value::Bool(true)) => {}
                    Some(Value::Bool(false)) => {
                        let Some(replacement) = default().filter(|value| !value.is_null()) else {
                            continue;
                        };
                        value = replacement;
                    }
                    _ => continue,
                }
            }
            inputs.insert(name, value);
        }
        inputs
    }
}

fn typed_input<'a>(value: Value<'a>, constraint: &'a Expression) -> Option<Value<'a>> {
    match constraint.as_variable().map(|ident| ident.as_str()) {
        Some("any") => Some(value),
        Some("bool") => value.convert(Some(ValueKind::Bool)),
        Some("number") => value.convert(Some(ValueKind::Number)),
        Some("string") => value.convert(Some(ValueKind::String)),
        _ if value.is_null() => {
            let call = constraint.as_func_call()?;
            if call.name.is_namespaced()
                || !matches!(
                    call.name.name.as_str(),
                    "object" | "map" | "set" | "list" | "tuple"
                )
            {
                return None;
            }
            let constraint = CollectionConstraint(call);
            match value {
                Value::Null(None) => Some(Value::NullCollection(constraint)),
                Value::NullCollection(previous) if previous == constraint => {
                    Some(Value::NullCollection(previous))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn literal(mut expr: &Expression) -> Option<Value<'_>> {
    while let Expression::Parenthesis(inner) = expr {
        expr = inner.inner();
    }
    match expr {
        Expression::Null(_) => Some(Value::Null(None)),
        Expression::Bool(value) => Some(Value::Bool(*value.value())),
        Expression::Number(value) => match value.as_repr() {
            Some(repr) => match repr.strip_prefix('-') {
                Some(unsigned) => number_value(unsigned.trim_start()).ok()?.negated(),
                None => number_value(repr).ok(),
            },
            None => Some(
                value
                    .value()
                    .as_u64()
                    .map_or(Value::OtherNumber, Value::Number),
            ),
        },
        Expression::String(value) => Some(Value::String(Cow::Borrowed(value.as_str()))),
        Expression::Object(object)
            if object.iter().all(|(key, value)| {
                (key.is_ident() || key.as_expr().and_then(Expression::as_str).is_some())
                    && (value.expr().is_str() || value.expr().is_bool() || value.expr().is_number())
            }) =>
        {
            Some(Value::Map {
                nonempty: !object.is_empty(),
            })
        }
        _ => None,
    }
}

enum NumberError {
    Invalid,
    Unsupported,
}

fn number_value(text: &str) -> Result<Value<'static>, NumberError> {
    if let Ok(integer) = text.parse() {
        return Ok(Value::Number(integer));
    }
    let negative = text.starts_with('-');
    let text = text.strip_prefix(['-', '+']).unwrap_or(text);
    if matches!(text, "inf" | "Inf") {
        return Ok(Value::OtherNumber);
    }
    let (mantissa, exponent, binary_exponent) = match text.find(['e', 'E', 'p', 'P']) {
        Some(index) => (
            &text[..index],
            text[index + 1..]
                .parse::<i64>()
                .map_err(|_| NumberError::Invalid)?,
            matches!(text.as_bytes()[index], b'p' | b'P'),
        ),
        None => (text, 0, false),
    };
    let (whole, fractional) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if (whole.is_empty() && fractional.is_empty())
        || !whole
            .bytes()
            .chain(fractional.bytes())
            .all(|byte| byte.is_ascii_digit())
    {
        return Err(NumberError::Invalid);
    }
    let digits = format!("{whole}{fractional}");
    let digits = digits.trim_start_matches('0');
    let signed = |number| {
        // Terraform preserves the sign when a conversion makes the number text.
        if negative {
            Value::NegativeNumber(number)
        } else {
            Value::Number(number)
        }
    };
    if digits.is_empty() {
        return Ok(signed(0));
    }
    // Extremely large exponents may overflow Terraform's evaluator. Keep
    // their effects unknown without rounding finite inputs through f64.
    if exponent.unsigned_abs() > 1_000_000 {
        return Err(NumberError::Unsupported);
    }
    if binary_exponent && exponent != 0 {
        return Ok(Value::OtherNumber);
    }
    let integer = decimal_unsigned_integer(digits, fractional.len(), exponent);
    Ok(integer.map_or(Value::OtherNumber, signed))
}

fn decimal_unsigned_integer(digits: &str, fractional_len: usize, exponent: i64) -> Option<u64> {
    let scale = exponent.checked_sub(fractional_len.try_into().ok()?)?;
    if scale >= 0 {
        digits
            .parse::<u64>()
            .ok()?
            .checked_mul(10_u64.checked_pow(scale.try_into().ok()?)?)
    } else {
        let whole_len = digits
            .len()
            .checked_sub(scale.unsigned_abs().try_into().ok()?)?;
        let (integer, removed) = digits.split_at(whole_len);
        if !removed.bytes().all(|byte| byte == b'0') {
            return None;
        }
        integer.parse().ok()
    }
}

struct Review<'a> {
    modules: &'a BTreeMap<PathBuf, Module<'a>>,
    findings: BTreeMap<(&'a Path, usize, usize), Diag>,
    visited: HashMap<&'a Path, HashSet<(Inputs<'a>, bool)>>,
}

impl<'a> Review<'a> {
    fn visit(
        &mut self,
        directory: &'a Path,
        inputs: Inputs<'a>,
        inherited_short_circuit_logic: bool,
        stack: &mut Vec<&'a Path>,
        address: &str,
    ) {
        let Some(module) = self.modules.get(directory) else {
            return;
        };
        // Avoid cyclic calls and cap context expansion in nested module graphs.
        if module.incomplete || stack.len() == 32 || stack.contains(&directory) {
            return;
        }
        let short_circuit_logic =
            inherited_short_circuit_logic || module.uses_short_circuit_logic();
        let visits = self.visited.entry(directory).or_default();
        if visits.len() == 64 || !visits.insert((inputs.clone(), short_circuit_logic)) {
            return;
        }
        let scope = Scope::new(module, inputs, short_circuit_logic);
        for (file, resource) in module.blocks("resource") {
            let [kind, name] = resource.labels.as_slice() else {
                continue;
            };
            let Some((attr, rule, confidence, message)) =
                review_resource(kind.as_str(), resource, &scope)
            else {
                continue;
            };
            if !scope.active(resource) || !uses_aws_provider(module, resource) {
                continue;
            }
            let Some((line, col)) = file.location(attr) else {
                continue;
            };
            self.findings
                .entry((file.path, line, col))
                .or_insert_with(|| {
                    let mut finding = diagnostic(file.path, line, col, rule, confidence, message);
                    let name = name.as_str();
                    if !name.chars().any(char::is_control) {
                        finding.labels.push((
                            "Resource".into(),
                            format!("{address}{}.{name}", kind.as_str()),
                        ));
                    }
                    finding
                });
        }
        stack.push(directory);
        for (_, call) in module
            .blocks("module")
            .filter(|(_, call)| scope.active(call))
        {
            let Some(directory) = local_source(directory, call) else {
                continue;
            };
            let Some((directory, child)) = self.modules.get_key_value(&directory) else {
                continue;
            };
            let [name] = call.labels.as_slice() else {
                continue;
            };
            let name = name.as_str();
            if !name.chars().any(char::is_control) {
                self.visit(
                    directory,
                    scope.child_inputs(call, child),
                    short_circuit_logic,
                    stack,
                    &format!("{address}module.{name}."),
                );
            }
        }
        stack.pop();
    }
}

fn uses_aws_provider(module: &Module<'_>, resource: &Block) -> bool {
    let name = match resource.body.get_attribute("provider") {
        None => "aws",
        Some(attr) => match &attr.value {
            Expression::Variable(name) => name.as_str(),
            Expression::Traversal(traversal) if matches!(traversal.operators.as_slice(), [op] if matches!(op.value(), TraversalOperator::GetAttr(_))) =>
            {
                let Some(name) = traversal.expr.as_variable() else {
                    return false;
                };
                name.as_str()
            }
            _ => return false,
        },
    };
    let mut requirements = module
        .blocks("terraform")
        .flat_map(|(_, block)| block.body.get_blocks("required_providers"))
        .filter_map(|block| block.body.get_attribute(name));
    let Some(requirement) = requirements.next() else {
        return name == "aws";
    };
    if requirements.next().is_some() {
        return false;
    }
    if requirement.value.is_str() {
        // Legacy shorthand specifies only a version constraint.
        return name == "aws";
    }
    let Some(requirement) = requirement.value.as_object() else {
        return false;
    };
    let mut source = None;
    for (key, value) in requirement {
        let Some(key_name) = key
            .as_ident()
            .map(|ident| ident.as_str())
            .or_else(|| key.as_expr().and_then(Expression::as_str))
        else {
            return false;
        };
        if key_name == "source" && source.replace(value.expr()).is_some() {
            return false;
        }
    }
    match source {
        None => name == "aws",
        Some(source) => matches!(
            source.as_str(),
            Some("hashicorp/aws" | "registry.terraform.io/hashicorp/aws")
        ),
    }
}

fn review_resource<'a>(
    kind: &str,
    resource: &'a Block,
    scope: &Scope<'a>,
) -> Option<(&'a Attribute, &'static str, Confidence, &'static str)> {
    let (attr, value, rule, confidence, message) = match kind {
        "aws_db_instance" => (
            resource.body.get_attribute("backup_retention_period")?,
            Value::Number(0),
            RDS_BACKUPS_DISABLED,
            Confidence::High,
            "A backup retention period of zero disables RDS automated backups. Set a positive retention period if the instance needs point-in-time recovery.",
        ),
        "aws_dynamodb_table" => {
            let mut recovery = resource.body.get_blocks("point_in_time_recovery");
            let block = recovery.next()?;
            if block.is_labeled()
                || recovery.next().is_some()
                || resource
                    .body
                    .get_blocks("dynamic")
                    .any(|block| block.has_labels(&["point_in_time_recovery"]))
            {
                return None;
            }
            (
                block.body.get_attribute("enabled")?,
                Value::Bool(false),
                DYNAMODB_PITR_DISABLED,
                Confidence::High,
                "This configuration disables DynamoDB point-in-time recovery for the table. Enable it if the table needs continuous backups.",
            )
        }
        "aws_ebs_volume" => (
            resource.body.get_attribute("type")?,
            Value::String(Cow::Borrowed("gp2")),
            EBS_GP2,
            Confidence::Medium,
            "This EBS volume uses gp2. Compare gp3 pricing and provisioned performance against the workload's IOPS and throughput requirements.",
        ),
        _ => return None,
    };
    let actual = scope.attribute(attr)?;
    let matches = match value {
        Value::Bool(expected) => actual.boolean() == Some(expected),
        Value::Number(expected) => actual.number() == Some(expected),
        _ => actual == value,
    };
    matches.then_some((attr, rule, confidence, message))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn analyze(files: &[(&str, &str)]) -> Vec<Diag> {
        let files: Vec<_> = files
            .iter()
            .map(|(path, source)| (Path::new(path), *source))
            .collect();
        scan(&files)
    }

    #[test]
    fn reports_explicit_settings_at_their_attribute_locations() {
        let source = r#"# resource "aws_db_instance" "comment" { backup_retention_period = 0 }
locals {
  script = <<-EOT
    resource "aws_ebs_volume" "text" { type = "gp2" }
  EOT
}
resource "aws_db_instance" "primary" {
  backup_retention_period = (0)
}
resource "aws_dynamodb_table" "records" {
  point_in_time_recovery { enabled = false }
}
resource "aws_ebs_volume" "disk" {
  type = "gp2"
}
"#
        .replace('\n', "\r\n");
        let findings = analyze(&[("infra/main.tf", &source)]);
        let actual: Vec<_> = findings
            .iter()
            .map(|diag| (diag.id.as_str(), diag.line, diag.col, diag.confidence))
            .collect();
        assert_eq!(
            actual,
            [
                (RDS_BACKUPS_DISABLED, 8, 3, Some(Confidence::High)),
                (DYNAMODB_PITR_DISABLED, 11, 28, Some(Confidence::High)),
                (EBS_GP2, 14, 3, Some(Confidence::Medium)),
            ]
        );
    }

    #[test]
    fn resolves_local_module_inputs_and_defaults_in_each_callers_scope() {
        let findings = analyze(&[
            (
                "stacks/prod/main.tf",
                r#"
module "first_safe" {
  source = "../../modules/service"
  retention = 7
  enable_backups = true
}
module "second_unsafe" {
  source = "../../modules/service"
  retention = local.retention
}
module "third_unsafe" {
  source = "../../modules/service"
  retention = 0
}
"#,
            ),
            ("stacks/prod/locals.tf", "locals { retention = 0 }\n"),
            (
                "modules/service/main.tf",
                r#"
module "storage" {
  source = "../storage"
  days = local.retention
  enable_backups = var.enable_backups
}
locals { retention = var.retention }
"#,
            ),
            (
                "modules/service/variables.tf",
                r#"
variable "retention" { type = number }
variable "enable_backups" {
  type = bool
  default = false
}
"#,
            ),
            (
                "modules/storage/main.tf",
                r#"
variable "days" { type = number }
variable "enable_backups" { type = bool }
resource "aws_db_instance" "db" {
  backup_retention_period = var.days
}
resource "aws_dynamodb_table" "table" {
  point_in_time_recovery { enabled = var.enable_backups }
}
"#,
            ),
        ]);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].id, RDS_BACKUPS_DISABLED);
        assert_eq!(findings[1].id, DYNAMODB_PITR_DISABLED);
        assert_eq!(findings[0].path, "modules/storage/main.tf");
        assert!(findings[0].labels.iter().any(|(kind, value)| {
            kind == "Resource" && value == "module.second_unsafe.module.storage.aws_db_instance.db"
        }));
    }

    #[test]
    fn converts_known_scalar_strings_at_typed_argument_boundaries() {
        let findings = analyze(&[
            (
                "main.tf",
                r#"
resource "aws_db_instance" "direct" { backup_retention_period = "0" }
resource "aws_db_instance" "disabled" {
  count = "0"
  backup_retention_period = "0"
}
resource "aws_dynamodb_table" "direct" {
  point_in_time_recovery { enabled = "false" }
}
resource "aws_dynamodb_table" "malformed" {
  point_in_time_recovery { enabled = "False" }
}
module "child" {
  source = "./child"
  count = "1"
  days = "0"
  recover = "false"
}
"#,
            ),
            (
                "child/main.tf",
                r#"
variable "days" { type = number }
variable "recover" { type = bool }
resource "aws_db_instance" "database" { backup_retention_period = var.days }
resource "aws_dynamodb_table" "table" {
  point_in_time_recovery { enabled = var.recover }
}
"#,
            ),
        ]);
        let locations: Vec<_> = findings
            .iter()
            .map(|finding| (finding.path.as_str(), finding.line, finding.id.as_str()))
            .collect();
        assert_eq!(
            locations,
            [
                ("child/main.tf", 4, RDS_BACKUPS_DISABLED),
                ("child/main.tf", 6, DYNAMODB_PITR_DISABLED),
                ("main.tf", 2, RDS_BACKUPS_DISABLED),
                ("main.tf", 8, DYNAMODB_PITR_DISABLED),
            ]
        );
    }

    #[test]
    fn follows_null_defaults_and_numeric_coalesce_in_rds_configuration() {
        let findings = analyze(&[
            (
                "main.tf",
                r#"
module "disabled" {
  source = "./database"
  backup_retention_period = 0
}
module "enabled" {
  source = "./database"
  backup_retention_period = 7
  enable_fallback = true
}
module "fallback" {
  source = "./database"
  backup_retention_period = null
  enable_fallback = true
}
module "explicit_disabled" {
  source = "./database"
  backup_retention_period = 0
  enable_fallback = true
}
"#,
            ),
            (
                "database/main.tf",
                r#"
variable "blue_green_update" {
  type = object({ enabled = optional(bool) })
  default = null
}
variable "backup_retention_period" { type = number }
variable "enable_fallback" {
  type = bool
  default = false
}
resource "aws_db_instance" "rds" {
  backup_retention_period = var.blue_green_update != null ? coalesce(var.backup_retention_period, 1) : var.backup_retention_period
}
resource "aws_db_instance" "conditional" {
  backup_retention_period = var.enable_fallback ? coalesce(var.backup_retention_period, 1) : 7
}
"#,
            ),
        ]);
        let resources: Vec<_> = findings
            .iter()
            .flat_map(|finding| &finding.labels)
            .filter(|(name, _)| name == "Resource")
            .map(|(_, resource)| resource.as_str())
            .collect();
        assert_eq!(
            resources,
            [
                "module.disabled.aws_db_instance.rds",
                "module.explicit_disabled.aws_db_instance.conditional",
            ],
            "{findings:?}"
        );
    }

    #[test]
    fn preserves_typed_nulls_across_matching_nested_collection_inputs() {
        let findings = analyze(&[
            ("main.tf", r#"module "wrapper" { source = "./wrapper" }"#),
            (
                "wrapper/main.tf",
                r#"
variable "settings" {
  type = object({ enabled = optional(bool) })
  default = null
}
variable "unrelated" {
  type = list(string)
  default = null
}
module "incompatible" {
  source = "./database"
  settings = var.unrelated
}
module "compatible" {
  source = "./database"
  settings = var.settings
}
"#,
            ),
            (
                "wrapper/database/main.tf",
                r#"
variable "settings" {
  type = object({
    enabled = optional(bool)
  })
}
resource "aws_db_instance" "rds" {
  backup_retention_period = var.settings != null ? 7 : 0
}
"#,
            ),
        ]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(
            findings[0].labels[0].1,
            "module.wrapper.module.compatible.aws_db_instance.rds"
        );
    }

    #[test]
    fn follows_terraform_mixed_scalar_conversions_and_unselected_coalesce_errors() {
        let findings = analyze(&[(
            "main.tf",
            r#"
locals {
  from_coalesce = coalesce("", 0)
  from_conditional = true ? 0 : "7"
}
resource "aws_db_instance" "coalesced" {
  backup_retention_period = local.from_coalesce
}
resource "aws_db_instance" "conditional" {
  backup_retention_period = local.from_conditional
}
resource "aws_db_instance" "unselected_error" {
  backup_retention_period = true ? 0 : (coalesce(null, null))
}
resource "aws_db_instance" "typed_null" {
  backup_retention_period = true ? 0 : coalesce(tobool(null), 1)
}
resource "aws_db_instance" "unchosen_fraction" {
  backup_retention_period = true ? 0 : 1e-400
}
resource "aws_db_instance" "later_fraction" {
  backup_retention_period = coalesce("0", 1e-400)
}
resource "aws_db_instance" "dynamic_type_fallback" {
  backup_retention_period = coalesce(tobool(null), 0, null)
}
resource "aws_db_instance" "failed_conversion" {
  backup_retention_period = true ? 0 : tonumber("invalid")
}
resource "aws_db_instance" "failed_boolean_conversion" {
  backup_retention_period = true ? 0 : tobool("wrong")
}
resource "aws_db_instance" "converted_text" {
  backup_retention_period = tonumber("+0.0")
}
resource "aws_db_instance" "binary_exponent_zero" {
  backup_retention_period = tonumber("0p42")
}
resource "aws_db_instance" "numeric_zero" {
  backup_retention_period = tonumber("-0e-300") == 0 ? 0 : 7
}
resource "aws_db_instance" "negated_expression" {
  backup_retention_period = - (tonumber("0"))
}
resource "aws_db_instance" "negated_integer" {
  backup_retention_period = -(-1) == 1 ? 0 : 7
}
resource "aws_db_instance" "negated_text" {
  backup_retention_period = tostring(- 0) == "-0" ? 0 : 7
}
resource "aws_db_instance" "textual_zero" {
  backup_retention_period = (true ? -0 : "other") == "0" ? 0 : 7
}
resource "aws_db_instance" "required_arguments" {
  backup_retention_period = coalesce(false, 0)
}
resource "aws_db_instance" "incompatible_branches" {
  backup_retention_period = true ? 0 : false
}
resource "aws_db_instance" "selected_error" {
  backup_retention_period = true ? coalesce(null, null) : 0
}
resource "aws_db_instance" "unequal_types" {
  backup_retention_period = local.from_coalesce == 0 ? 0 : 7
}
resource "aws_db_instance" "invalid_numeric_text" {
  backup_retention_period = tonumber(" 0 ")
}
resource "aws_db_instance" "selected_fraction" {
  backup_retention_period = coalesce(1e-400, 0)
}
resource "aws_db_instance" "later_invalid_conversion" {
  backup_retention_period = coalesce(0, tonumber("0_0"))
}
resource "aws_db_instance" "valid_boolean_conversion" {
  backup_retention_period = true ? 0 : tobool("1")
}
resource "aws_db_instance" "selected_failed_conversion" {
  backup_retention_period = true ? tonumber("invalid") : 0
}
resource "aws_db_instance" "invalid_typed_null_fallback" {
  backup_retention_period = coalesce(0, false, tonumber(null))
}
resource "aws_dynamodb_table" "coerced_flag" {
  point_in_time_recovery { enabled = coalesce(false, "true") }
}
"#,
        )]);
        let resources: Vec<_> = findings
            .iter()
            .map(|finding| finding.labels[0].1.as_str())
            .collect();
        assert_eq!(
            resources,
            [
                "aws_db_instance.coalesced",
                "aws_db_instance.conditional",
                "aws_db_instance.unselected_error",
                "aws_db_instance.typed_null",
                "aws_db_instance.unchosen_fraction",
                "aws_db_instance.later_fraction",
                "aws_db_instance.dynamic_type_fallback",
                "aws_db_instance.failed_conversion",
                "aws_db_instance.failed_boolean_conversion",
                "aws_db_instance.converted_text",
                "aws_db_instance.binary_exponent_zero",
                "aws_db_instance.numeric_zero",
                "aws_db_instance.negated_expression",
                "aws_db_instance.negated_integer",
                "aws_db_instance.negated_text",
                "aws_dynamodb_table.coerced_flag",
            ],
            "{findings:?}"
        );
    }

    #[test]
    fn gates_short_circuit_logic_on_the_terraform_version_including_local_callers() {
        let child = r#"
resource "aws_db_instance" "left_controls_or" {
  backup_retention_period = true || null ? 0 : 7
}
resource "aws_db_instance" "right_controls_or" {
  backup_retention_period = null || true ? 0 : 7
}
resource "aws_db_instance" "left_controls_and" {
  backup_retention_period = false && tobool("wrong") ? 7 : 0
}
resource "aws_db_instance" "null_controls_and" {
  backup_retention_period = tobool("wrong") && tostring(null) ? 7 : 0
}
resource "aws_db_instance" "invalid_operand" {
  backup_retention_period = true || "wrong" ? 0 : 7
}
resource "aws_db_instance" "invalid_typed_null" {
  backup_retention_period = tonumber(null) || true ? 0 : 7
}
resource "aws_db_instance" "no_controlling_operand" {
  backup_retention_period = false || null ? 0 : 7
}
resource "aws_db_instance" "unresolved_operand" {
  backup_retention_period = true || var.external ? 0 : 7
}
"#;
        for constraint in ["", ">= 1.11.1", "< 1.13", ">= 1.12.0-beta1"] {
            let root = format!(
                "terraform {{ required_version = {constraint:?} }}\nmodule \"db\" {{ source = \"./db\" }}"
            );
            assert!(analyze(&[("main.tf", &root), ("db/main.tf", child)]).is_empty());
        }
        for constraint in [">= 1.12, < 2.0", "~> 1.12.0", "1.12.2", "> 1.12.0"] {
            let root = format!(
                "terraform {{ required_version = {constraint:?} }}\nmodule \"db\" {{ source = \"./db\" }}"
            );
            let findings = analyze(&[("main.tf", &root), ("db/main.tf", child)]);
            let resources: Vec<_> = findings
                .iter()
                .map(|row| row.labels[0].1.as_str())
                .collect();
            assert_eq!(
                resources,
                [
                    "module.db.aws_db_instance.left_controls_or",
                    "module.db.aws_db_instance.right_controls_or",
                    "module.db.aws_db_instance.left_controls_and",
                    "module.db.aws_db_instance.null_controls_and",
                ],
            );
        }
    }

    #[test]
    fn distinguishes_a_null_argument_from_an_unknown_argument_and_retains_its_type() {
        let findings = analyze(&[
            (
                "main.tf",
                r#"
variable "external_retention" { type = number }
module "invalid_bool_null" {
  source = "./database"
  days = tobool(null)
}
module "reset_to_default" {
  source = "./database"
  days = tostring(null)
}
module "unresolved" {
  source = "./database"
  days = var.external_retention
}
"#,
            ),
            (
                "database/main.tf",
                r#"
variable "days" {
  type = number
  nullable = (false)
  default = (0)
}
variable "optional_bool" {
  type = bool
  default = null
}
resource "aws_db_instance" "defaulted" {
  backup_retention_period = var.days
}
resource "aws_db_instance" "incompatible" {
  backup_retention_period = coalesce(var.optional_bool, 0)
}
"#,
            ),
        ]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(
            findings[0].labels[0].1,
            "module.reset_to_default.aws_db_instance.defaulted"
        );
    }

    #[test]
    fn avoids_findings_from_number_underflow_and_unproven_unicode_inequality() {
        let findings = analyze(&[(
            "main.tf",
            r#"
resource "aws_db_instance" "still_nonzero" { backup_retention_period = 1e-400 }
resource "aws_db_instance" "canonical_equivalent" {
  backup_retention_period = "\u00e9" == "e\u0301" ? 7 : 0
}
resource "aws_db_instance" "distinct_numbers" {
  backup_retention_period = 9007199254740992.0 == 9007199254740993.0 ? 0 : 7
}
resource "aws_db_instance" "exact_zero" { backup_retention_period = 0.0e-400 }
"#,
        )]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].labels[0].1, "aws_db_instance.exact_zero");
    }

    #[test]
    fn leaves_unresolved_inputs_and_uninstantiated_blocks_alone() {
        let findings = analyze(&[
            (
                "main.tf",
                r#"
variable "retention" { default = 0 }
variable "enable" { default = true }
resource "aws_db_instance" "root_input" { backup_retention_period = var.retention }
resource "aws_db_instance" "safe" { backup_retention_period = 7 }
resource "aws_db_instance" "unknown_count" {
  count = var.enable ? 1 : 0
  backup_retention_period = 0
}
resource "aws_db_instance" "empty_each" {
  for_each = {}
  backup_retention_period = 0
}
resource "aws_dynamodb_table" "other_enabled" {
  ttl { enabled = false }
}
resource "aws_dynamodb_table" "dynamic_block" {
  dynamic "point_in_time_recovery" {
    for_each = var.settings
    content { enabled = false }
  }
}
resource "aws_ebs_volume" "template" { type = "gp${var.generation}" }
locals {
  first = local.second
  second = local.first
  count = true ? 0 : 1
}
resource "aws_db_instance" "cyclic_local" { backup_retention_period = local.first }
module "unknown_input" {
  source = "./modules/unknown"
  retention = var.retention
}
module "disabled" {
  source = "./modules/disabled"
  count = local.count
}
module "remote" { source = "example/registry/aws" }
"#,
            ),
            (
                "modules/unknown/main.tf",
                r#"
variable "retention" { default = 0 }
resource "aws_db_instance" "db" { backup_retention_period = var.retention }
"#,
            ),
            (
                "modules/disabled/main.tf",
                r#"
resource "aws_db_instance" "db" { backup_retention_period = 0 }
"#,
            ),
        ]);
        assert!(findings.is_empty());
    }

    #[test]
    fn resolves_boolean_counts_in_local_modules() {
        let findings = analyze(&[
            (
                "example/main.tf",
                r#"
module "disabled" {
  source = "./table"
  create_table = false
}
module "active" { source = "./table" }
"#,
            ),
            (
                "example/table/main.tf",
                r#"
variable "create_table" { default = true }
variable "autoscaling" { default = false }
variable "replica" { default = false }
variable "unknown" { type = bool }
resource "aws_dynamodb_table" "active" {
  count = var.create_table && !(var.autoscaling || var.replica) ? 1 : 0
  point_in_time_recovery { enabled = false }
}
resource "aws_dynamodb_table" "unknown" {
  count = var.create_table || var.unknown ? 1 : 0
  point_in_time_recovery { enabled = false }
}
resource "aws_dynamodb_table" "mistyped" {
  count = var.create_table || 42 ? 1 : 0
  point_in_time_recovery { enabled = false }
}
"#,
            ),
        ]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, DYNAMODB_PITR_DISABLED);
        assert_eq!(findings[0].line, 8);
        assert!(findings[0].labels.iter().any(|(kind, value)| {
            kind == "Resource" && value == "module.active.aws_dynamodb_table.active"
        }));
    }

    #[test]
    fn skips_modules_with_overrides_json_or_malformed_hcl_and_checks_provider_identity() {
        let volume = r#"resource "aws_ebs_volume" "volume" { type = "gp2" }"#;
        let findings = analyze(&[
            ("override/main.tf", volume),
            ("override/main_override.tf", ""),
            ("mixed/main.tf", volume),
            ("mixed/extra.tf.json", "{}"),
            ("malformed/main.tf", volume),
            ("malformed/extra.tf", "resource {"),
            ("custom/main.tf", volume),
            (
                "custom/provider.tf",
                r#"
terraform {
  required_providers {
    aws = { source = "example/aws" }
  }
}
"#,
            ),
            ("other/main.tf", volume),
        ]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, "other/main.tf");
    }
}
