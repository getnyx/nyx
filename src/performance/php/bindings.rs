//! PHP variables live in the function, including foreach targets. Only
//! inherit an identity from a single assignment dominating the use.
use super::*;
use std::collections::HashMap;

#[derive(Default)]
struct Entry {
    formal: Option<u32>,
    unique: bool,
    writes: u32,
    // The direct enclosing block and RHS of a simple local assignment.
    init: Option<(usize, Span)>,
    item: Option<(u16, Span)>,
}

#[derive(PartialEq)]
enum Shape {
    Array,
    Pdo,
    Other,
}

pub(super) struct Bindings<'a> {
    pub(super) names: &'a project::PhpNames,
    bytes: &'a [u8],
    variables: HashMap<&'a str, Entry>,
    shapes: Vec<Shape>,
    pub(super) complete: bool,
    pub(super) escaped: Vec<Value>,
    exposed: HashMap<&'a str, Option<usize>>,
}

pub(super) fn targets(n: Node<'_>) -> Option<Vec<Node<'_>>> {
    let target = children(n).nth(1)?;
    let vars = if target.kind() == "pair" {
        children(target).collect()
    } else {
        vec![target]
    };
    vars.iter()
        .all(|v| v.kind() == "variable_name")
        .then_some(vars)
}

impl<'a> Bindings<'a> {
    pub(super) fn new(
        function: Node<'_>,
        bytes: &'a [u8],
        imports: &'a Imports<'_>,
        summary: &FuncSummary,
    ) -> Self {
        let mut b = Self {
            names: project::PhpNames::get(imports, function, bytes),
            bytes,
            variables: HashMap::new(),
            shapes: Vec::new(),
            complete: false,
            exposed: Default::default(),
            escaped: Vec::new(),
        };
        b.complete = b.collect(function, summary).is_some();
        b
    }

    fn collect(&mut self, function: Node<'_>, summary: &FuncSummary) -> Option<()> {
        let bytes = self.bytes;
        let body = function.child_by_field_name("body")?;
        if body.descendant_count() > MAX_NODES {
            return None;
        }
        for (i, param) in children(function.child_by_field_name("parameters")?).enumerate() {
            let name = text(param.child_by_field_name("name")?, bytes);
            if param.kind() != "simple_parameter"
                || name.len() > 256
                || param.child_by_field_name("reference_modifier").is_some()
                || name.strip_prefix('$')? != summary.param_names.get(i)?
            {
                return None;
            }
            let shape = match param.child_by_field_name("type") {
                Some(t) if text(t, bytes).eq_ignore_ascii_case("array") => Shape::Array,
                Some(t) if self.names.global_class(t, bytes).as_deref() == Some("pdo") => {
                    Shape::Pdo
                }
                _ => Shape::Other,
            };
            self.shapes.push(shape);
            self.variables.entry(name).or_default().formal = Some(i as u32);
        }
        if self.shapes.len() != summary.param_names.len() {
            return None;
        }
        let mut calls = Vec::new();
        let mut pending = vec![(body, 0)];
        while let Some((n, depth)) = pending.pop() {
            if depth >= MAX_DEPTH {
                return None;
            }
            if matches!(
                n.kind(),
                "function_call_expression"
                    | "member_call_expression"
                    | "scoped_call_expression"
                    | "nullsafe_member_call_expression"
                    | "object_creation_expression"
            ) {
                calls.push(n);
            }
            match n.kind() {
                // Includes, variable variables, references and jumps can
                // invalidate even an otherwise unique assignment.
                "dynamic_variable_name"
                | "reference_assignment_expression"
                | "by_ref"
                | "global_declaration"
                | "function_static_declaration"
                | "goto_statement"
                | "include_expression"
                | "include_once_expression"
                | "require_expression"
                | "require_once_expression"
                | "yield_expression"
                | "list_literal" => return None,
                "function_definition" | "class_declaration" | "arrow_function" => continue,
                "anonymous_class" => calls.push(n),
                "anonymous_function" => {
                    if let Some(captures) =
                        children(n).find(|n| n.kind() == "anonymous_function_use_clause")
                        && children(captures).any(|v| v.kind() != "variable_name")
                    {
                        return None;
                    }
                    continue;
                }
                "function_call_expression" => {
                    let raw = text(n.child_by_field_name("function")?, bytes);
                    if self.builtin(n, "extract")
                        || raw.rsplit('\\').next().is_some_and(|s| {
                            s.eq_ignore_ascii_case("extract") || s.eq_ignore_ascii_case("eval")
                        })
                    {
                        return None;
                    }
                }
                "assignment_expression"
                | "augmented_assignment_expression"
                | "update_expression" => {
                    let left = n
                        .child_by_field_name("left")
                        .or_else(|| n.child_by_field_name("argument"))?;
                    if let Some(e) = self.write(left)
                        && left.kind() == "variable_name"
                        && n.kind() == "assignment_expression"
                        && n.parent()?.kind() == "expression_statement"
                        && n.parent()?.parent()?.kind() == "compound_statement"
                    {
                        e.init = Some((
                            n.parent()?.parent()?.id(),
                            n.child_by_field_name("right")?.into(),
                        ));
                    }
                }
                "unset_statement" => {
                    for var in children(n) {
                        self.write(var);
                    }
                }
                "catch_clause" => {
                    if let Some(v) = n.child_by_field_name("name") {
                        self.write(v);
                    }
                }
                "foreach_statement" => {
                    for var in targets(n)? {
                        self.write(var);
                    }
                }
                _ => {}
            }
            pending.extend(children(n).map(|v| (v, depth + 1)));
        }
        // Unrecognized calls may take a variable by reference, including
        // inside a try, switch or unsupported loop that emits no costs.
        for n in calls {
            self.escape(n);
        }
        Some(())
    }

    pub(super) fn exposed(&self, n: Node<'_>) -> bool {
        self.exposed.contains_key(text(n, self.bytes))
    }

    pub(super) fn exposed_elsewhere(&self, var: Node<'_>, site: Node<'_>) -> bool {
        self.exposed
            .get(text(var, self.bytes))
            .is_some_and(|id| *id != Some(site.id()))
    }

    fn escape(&mut self, n: Node<'_>) {
        if matches!(
            self.name(n).as_deref(),
            Some(
                "count"
                    | "array_sum"
                    | "array_product"
                    | "min"
                    | "max"
                    | "in_array"
                    | "array_search"
                    | "array_merge"
                    | "array_keys"
                    | "array_reverse"
                    | "array_values"
                    | "array_key_exists"
                    | "isset"
                    | "rawurlencode"
                    | "urlencode"
                    | "file_get_contents"
            )
        ) {
            return;
        }
        if n.kind() == "member_call_expression"
            && call(n, self.bytes).is_some_and(|c| {
                c.leaf.eq_ignore_ascii_case("prepare") && c.receiver.is_some_and(|v| self.pdo(v))
            })
        {
            return;
        }
        let Some(list) = n
            .child_by_field_name("arguments")
            .or_else(|| children(n).find(|x| x.kind() == "arguments"))
        else {
            return;
        };
        for wrapper in children(list) {
            let Some(mut v) = children(wrapper).last().map(peel) else {
                continue;
            };
            while matches!(v.kind(), "subscript_expression" | "variadic_unpacking") {
                let Some(arg) = children(v).next() else { break };
                v = peel(arg);
            }
            let id = self.value(v);
            if v.kind() == "variable_name" {
                self.exposed
                    .entry(text(v, self.bytes))
                    .and_modify(|site| *site = None)
                    .or_insert(Some(n.id()));
            }
            if matches!(id, Value::Param(_)) {
                self.escaped.push(id);
            }
        }
    }

    fn write(&mut self, mut var: Node<'_>) -> Option<&mut Entry> {
        while var.kind() == "subscript_expression" {
            var = peel(children(var).next()?);
        }
        if var.kind() != "variable_name" {
            return None;
        }
        let e = self.variables.entry(text(var, self.bytes)).or_default();
        e.writes += 1;
        Some(e)
    }

    fn entry(&self, var: Node<'_>) -> Option<&Entry> {
        (var.kind() == "variable_name").then(|| self.variables.get(text(var, self.bytes)))?
    }

    pub(super) fn local_writes(&self, var: Node<'_>, writes: u32) -> bool {
        self.entry(var)
            .is_some_and(|e| e.formal.is_none() && e.writes == writes)
    }

    pub(super) fn initializer<'t>(&self, var: Node<'t>) -> Option<Node<'t>> {
        let var = peel(var);
        let entry = self.entry(var)?;
        if entry.formal.is_some() || entry.writes != 1 {
            return None;
        }
        let (block, pos) = entry.init?;
        if pos.end as usize > var.start_byte() {
            return None;
        }
        let owner = std::iter::successors(var.parent(), Node::parent).find(|v| v.id() == block)?;
        exact(owner, pos).map(peel)
    }

    pub(super) fn bind(&mut self, n: Node<'_>, index: u16) {
        let vars = if n.kind() == "foreach_statement" {
            targets(n).unwrap_or_default()
        } else {
            n.child_by_field_name("initialize")
                .and_then(|init| init.child_by_field_name("left"))
                .into_iter()
                .collect()
        };
        let keyed = vars.len() == 2 || n.kind() == "for_statement";
        for (i, var) in vars.into_iter().enumerate() {
            if self.local_writes(
                var,
                if n.kind() == "foreach_statement" {
                    1
                } else {
                    2
                },
            ) && let Some(body) = n.child_by_field_name("body")
            {
                let entry = self.variables.entry(text(var, self.bytes)).or_default();
                entry.item = Some((index, body.into()));
                entry.unique = keyed && i == 0;
            }
        }
    }

    // Keys and unit-step counters can identify a single iteration.
    // Values from a PHP array can repeat.
    pub(super) fn unique_item(&self, mut n: Node<'_>) -> bool {
        for _ in 0..12 {
            n = peel(n);
            if self.entry(n).is_some_and(|e| e.unique) {
                return matches!(self.value(n), Value::Item(_));
            }
            let Some(init) = self.initializer(n) else {
                break;
            };
            n = init;
        }
        false
    }

    pub(super) fn value(&self, mut n: Node<'_>) -> Value {
        for _ in 0..12 {
            n = peel(n);
            let Some(e) = self.entry(n) else { break };
            if let Some(i) = e.formal {
                if e.writes == 0 {
                    return Value::Param(i);
                }
                break;
            }
            if let Some((i, body)) = e.item
                && n.start_byte() >= body.start as usize
                && n.end_byte() <= body.end as usize
            {
                return Value::Item(i);
            }
            let Some(rhs) = self.initializer(n) else {
                break;
            };
            if rhs.kind() != "variable_name" {
                return Value::Local(rhs.start_byte() as u32);
            }
            n = rhs;
        }
        Value::Unknown
    }

    fn shape(&self, id: Value) -> Option<&Shape> {
        let Value::Param(i) = id else { return None };
        self.shapes.get(i as usize)
    }

    pub(super) fn array(&self, id: Value) -> bool {
        self.shape(id) == Some(&Shape::Array)
    }

    pub(super) fn pdo(&self, n: Node<'_>) -> bool {
        self.shape(self.value(n)) == Some(&Shape::Pdo)
            || self.initializer(n).is_some_and(|rhs| {
                rhs.kind() == "object_creation_expression"
                    && children(rhs)
                        .next()
                        .and_then(|class| self.names.global_class(class, self.bytes))
                        .as_deref()
                        == Some("pdo")
            })
    }

    pub(super) fn name(&self, n: Node<'_>) -> Option<String> {
        if n.kind() != "function_call_expression" {
            return None;
        }
        self.names
            .builtin(n.child_by_field_name("function")?, self.bytes)
    }

    pub(super) fn builtin(&self, n: Node<'_>, name: &str) -> bool {
        self.name(n).as_deref() == Some(name)
    }
}
