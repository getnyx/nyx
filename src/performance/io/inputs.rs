//! Resolve just the data consumed by a read, independently for each actual.
//! Operation.dependencies covers the entire call (including the client and
//! unused arguments), so by itself cannot prove that the lookup key changes.
use super::*;

pub(super) fn async_body(function: Node<'_>, bytes: &[u8]) -> bool {
    function.child(0).is_some_and(|n| n.kind() == "async")
        || children(function).any(|n| {
            n.kind() == "function_modifiers"
                && text(n, bytes).split_whitespace().any(|m| m == "async")
        })
}

pub(super) struct Scope<'a, 't> {
    function: Node<'t>,
    bytes: &'a [u8],
    summary: &'a FuncSummary,
    bindings: local::Bindings<'a>,
    standard: &'a dyn Fn(Node<'t>, &str) -> bool,
    regions: Vec<Option<(Node<'t>, Node<'t>)>>,
}

impl<'a, 't> Scope<'a, 't> {
    pub(super) fn new(
        function: Node<'t>,
        bytes: &'a [u8],
        facts: &FunctionFacts,
        summary: &'a FuncSummary,
        standard: &'a dyn Fn(Node<'t>, &str) -> bool,
    ) -> Option<Self> {
        if summary.param_names.len() > 32 || facts.loops.len() > 64 {
            return None;
        }
        let bindings = local::Bindings::new(function, bytes)?;
        let regions = facts
            .loops
            .iter()
            .map(|r| {
                let node = function
                    .named_descendant_for_byte_range(r.span.start as usize, r.span.end as usize)?;
                if !matches!(
                    node.kind(),
                    "for_statement" | "for_expression" | "for_in_clause"
                ) || matches!(r.bound, Bound::Fixed(n) if n<=local::SMALL)
                {
                    return None;
                }
                let target = node
                    .child_by_field_name("pattern")
                    .or_else(|| node.child_by_field_name("left"))?;
                let source = node
                    .child_by_field_name("right")
                    .or_else(|| node.child_by_field_name("value"))?;
                if batched(source, function, bytes, &bindings) {
                    return None;
                }
                let region = if node.kind() == "for_in_clause" {
                    node.parent()?
                } else {
                    node.child_by_field_name("body")?
                };
                if node.kind() == "for_in_clause"
                    && children(region).any(|n| n.kind() == "if_clause")
                {
                    return None;
                }
                Some((region, target))
            })
            .collect();
        Some(Self {
            function,
            bytes,
            summary,
            bindings,
            standard,
            regions,
        })
    }

    pub(super) fn actual(&self, node: Node<'t>) -> async_work::Actual {
        use async_work::Actual;
        let node = peel(node);
        if node.kind() == "identifier" {
            let name = text(node, self.bytes);
            if self.bindings.patterns.contains(name) || self.bindings.writes.contains_key(name) {
                return Actual::Unknown;
            }
            if let Some(i) = self
                .summary
                .param_names
                .iter()
                .take(32)
                .position(|n| n == name)
            {
                return Actual::Formal(i as u8);
            }
        }
        Actual::literal(node, self.bytes)
    }

    pub(super) fn eager(&self, node: Node<'t>, bound: bool, driver: bool) -> bool {
        if !driver
            && (!bound
                || self.bindings.deferred
                || self
                    .function
                    .parent()
                    .is_some_and(|p| p.kind() == "decorated_definition")
                || self
                    .function
                    .prev_named_sibling()
                    .is_some_and(|n| n.kind() == "attribute_item"))
        {
            return false;
        }
        !std::iter::successors(node.parent(), Node::parent)
            .take_while(|n| *n != self.function)
            .any(|p| {
                matches!(
                    p.kind(),
                    "async_block"
                        | "closure_expression"
                        | "lambda"
                        | "generator_expression"
                        | "function_definition"
                        | "function_item"
                        | "const_block"
                )
            })
    }

    pub(super) fn eligible(&self, node: Node<'t>, op: &Operation, bound: bool) -> bool {
        // An exit path in a nested loop cannot be charged as a read for
        // every outer item. An invocation of a decorated or lazy helper
        // need not enter the helper at all.
        if op.enclosing_loop != op.repeated_by {
            return false;
        }
        let region = if let Some(i) = op.repeated_by {
            let Some(Some((region, _))) = self.regions.get(i as usize) else {
                return false;
            };
            *region
        } else {
            if !bound
                || self.bindings.deferred
                || self
                    .function
                    .parent()
                    .is_some_and(|p| p.kind() == "decorated_definition")
                || self
                    .function
                    .prev_named_sibling()
                    .is_some_and(|n| n.kind() == "attribute_item")
            {
                return false;
            }
            self.function
        };
        if self.bindings.cached(
            node,
            self.function,
            self.bytes,
            region.byte_range(),
            op.repeated_by.is_none(),
        ) {
            return false;
        }
        !std::iter::successors(node.parent(), Node::parent)
            .take_while(|p| *p != self.function)
            .any(|p| {
                matches!(
                    p.kind(),
                    "async_block"
                        | "closure_expression"
                        | "lambda"
                        | "generator_expression"
                        | "boolean_operator"
                        | "try_statement"
                        | "match_expression"
                )
            })
    }

    pub(super) fn callable(&self, target: Node<'t>) -> bool {
        !self.bindings.external
            && !std::iter::successors(self.function.parent(), Node::parent)
                .any(|n| matches!(n.kind(), "function_definition" | "lambda" | "function_item"))
            && self.bindings.unshadowed_target(target, self.bytes)
    }

    pub(super) fn arguments(
        &self,
        node: Node<'t>,
        call: &Call<'_, 't>,
        op: &Operation,
    ) -> Option<Arguments> {
        let inputs: Vec<_> = children(call.args)
            .map(|arg| self.inputs(&[arg], op))
            .collect::<Option<_>>()?;
        if inputs.len() != op.arguments.len() || inputs.iter().all(|v| *v == Input::default()) {
            return None;
        }
        Some(Arguments {
            awaited: async_work::awaited(node),
            independent: false,
            inputs,
        })
    }

    // For named SQL binds we need the literal keys, even when the map
    // was created in the loop. Accept one definition and no intervening
    // uses that might have changed or exposed the container.
    pub(super) fn bind_container(&self, node: Node<'t>) -> Option<Node<'t>> {
        let name = text(node, self.bytes);
        if node.kind() != "identifier" || !self.bindings.writes.contains_key(name) {
            return Some(node);
        }
        let [at] = self.bindings.writes.get(name)?.as_slice() else {
            return None;
        };
        let value = assigned(self.function, node, *at, name.len())?;
        let between =
            std::str::from_utf8(self.bytes.get(value.end_byte()..node.start_byte())?).ok()?;
        if between
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .any(|part| part == name)
        {
            return None;
        }
        matches!(value.kind(), "tuple" | "list" | "dictionary").then_some(value)
    }

    pub(super) fn inputs(&self, values: &[Node<'t>], op: &Operation) -> Option<Input> {
        let mut pending = values.to_vec();
        let mut result = Input::default();
        let mut left = 256usize;
        while let Some(node) = pending.pop() {
            left = left.checked_sub(1)?;
            if node.named_child_count().saturating_add(pending.len()) > left {
                return None;
            }
            let node = peel(node);
            match node.kind() {
                "identifier" => {
                    self.name(node, text(node, self.bytes), op, &mut result, &mut pending)
                }
                "attribute" => pending.push(node.child_by_field_name("object")?),
                "field_expression" | "keyword_argument" => {
                    pending.push(node.child_by_field_name("value")?)
                }
                "interpolation" => pending.push(node.child_by_field_name("expression")?),
                "macro_invocation" => {
                    let path = text(node.child_by_field_name("macro")?, self.bytes);
                    let name = path.rsplit("::").next()?;
                    match path {
                        "format" | "vec" if (self.standard)(node, name) => {}
                        "params" | "rusqlite::params" | "std::format" | "alloc::format"
                        | "std::vec" | "alloc::vec" => {}
                        _ => continue,
                    }
                    let tokens = children(node).find(|n| n.kind() == "token_tree")?;
                    // A macro token tree is not an expression AST. Restrict
                    // explicit arguments to simple values. A named override
                    // can replace an implicit capture and a field or function
                    // name can otherwise look like a parameter reference.
                    if tokens.child_count() > 128
                        || (0..tokens.child_count())
                            .filter_map(|i| tokens.child(i as u32))
                            .any(|t| matches!(t.kind(), "=" | "." | "::" | "!" | "token_tree"))
                    {
                        continue;
                    }
                    let mut args = children(tokens);
                    if name == "format" {
                        let fmt = args.next()?;
                        if fmt.kind() != "string_literal"
                            || fmt.end_byte() - fmt.start_byte() > 4096
                        {
                            continue;
                        }
                        // Implicit captures are absent from the Rust syntax tree.
                        // Skip escaped braces and never scan ordinary string data.
                        let mut rest = text(fmt, self.bytes);
                        while let Some((_, after)) = rest.split_once('{') {
                            if let Some(escaped) = after.strip_prefix('{') {
                                rest = escaped;
                                continue;
                            }
                            let (field, next) = after.split_once('}')?;
                            let key = field.split(':').next()?;
                            if !key.is_empty() {
                                self.name(fmt, key, op, &mut result, &mut pending)
                            }
                            rest = next;
                        }
                    }
                    pending.extend(args);
                }
                "call" | "call_expression" => {
                    let f = call(node, self.bytes)?;
                    match (f.receiver, f.leaf) {
                        (
                            Some(receiver),
                            "as_str" | "as_ref" | "to_string" | "to_owned" | "clone" | "strip"
                            | "lower" | "upper",
                        ) => pending.push(receiver),
                        (None, "str" | "int" | "bytes")
                            if self.summary.lang == "python"
                                && !self.bindings.external
                                && self.bindings.unshadowed_target(f.function, self.bytes) =>
                        {
                            pending.extend(children(f.args))
                        }
                        _ => {}
                    }
                }
                "dictionary" => {
                    // Only the last value for a repeated literal key
                    // survives construction of a Python request map.
                    let mut seen = std::collections::HashSet::new();
                    let entries = children(node).collect::<Vec<_>>();
                    for entry in entries.into_iter().rev() {
                        if entry.kind() != "pair" {
                            return None;
                        }
                        let key = entry.child_by_field_name("key")?;
                        if key.kind() == "string"
                            && !children(key).any(|n| n.kind() == "interpolation")
                            && !seen.insert(text(key, self.bytes).trim_matches(['\'', '"']))
                        {
                            continue;
                        }
                        pending.push(entry);
                    }
                }
                "subscript"
                | "index_expression"
                | "tuple"
                | "tuple_expression"
                | "list"
                | "array_expression"
                | "pair"
                | "binary_operator"
                | "binary_expression"
                | "unary_expression"
                | "unary_operator"
                | "string"
                | "concatenated_string"
                | "token_tree" => pending.extend(children(node)),
                _ => {}
            }
        }
        Some(result)
    }

    fn name(
        &self,
        node: Node<'t>,
        name: &str,
        op: &Operation,
        result: &mut Input,
        pending: &mut Vec<Node<'t>>,
    ) {
        if self.bindings.patterns.contains(name) {
            if let Some(i) = op.repeated_by
                && let Some((region, target)) = self.regions[i as usize]
                && region.byte_range().contains(&node.start_byte())
                && !self.bindings.writes.contains_key(name)
                && std::iter::once(target)
                    .chain(children(target))
                    .map(peel)
                    .any(|item| item.kind() == "identifier" && text(item, self.bytes) == name)
            {
                result.items |= 1 << i;
            }
            return;
        }
        let formal = self.summary.param_names.iter().position(|p| p == name);
        match (formal, self.bindings.writes.get(name).map(Vec::as_slice)) {
            (Some(i), None) => result.params |= 1 << i,
            // A single earlier assignment in a block enclosing the use is
            // sufficient. Reject branch joins, rebinding and loop carry.
            (None, Some([at])) => {
                if let Some(value) = assigned(self.function, node, *at, name.len()) {
                    pending.push(value);
                }
            }
            _ => {}
        }
    }
}

fn assigned<'t>(function: Node<'t>, node: Node<'t>, at: usize, width: usize) -> Option<Node<'t>> {
    let assignment = function
        .named_descendant_for_byte_range(at, at + width)?
        .parent()?;
    if assignment.end_byte() > node.start_byte()
        || !matches!(assignment.kind(), "assignment" | "let_declaration")
    {
        return None;
    }
    let mut block = assignment.parent()?;
    if block.kind() == "expression_statement" {
        block = block.parent()?
    }
    if block.kind() != "block" || !block.byte_range().contains(&node.start_byte()) {
        return None;
    }
    assignment
        .child_by_field_name("right")
        .or_else(|| assignment.child_by_field_name("value"))
}

fn batched<'t>(
    mut source: Node<'t>,
    function: Node<'t>,
    bytes: &[u8],
    bindings: &local::Bindings<'_>,
) -> bool {
    for _ in 0..8 {
        source = peel(source);
        let value = text(source, bytes);
        if value
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .any(|name| {
                matches!(
                    name,
                    "batched"
                        | "batch"
                        | "batches"
                        | "chunks"
                        | "chunks_exact"
                        | "chunks_mut"
                        | "array_chunks"
                        | "chunked"
                        | "windows"
                        | "bulk"
                        | "groupby"
                )
            })
        {
            return true;
        }
        if source.kind() != "identifier" {
            return false;
        }
        let Some(writes) = bindings.writes.get(value) else {
            return false;
        };
        let [at] = writes.as_slice() else { return true };
        let Some(rhs) = assigned(function, source, *at, value.len()) else {
            return true;
        };
        source = rhs;
    }
    true
}
