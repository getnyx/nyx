//! Recognize the complete declaration and body before projecting return edges.
//! A single SSA use can be a name, a computed expression, or a closure capture.

use super::{Selector, TRUE};
use crate::summary::SinkSiteLocator;
use crate::symbol::Lang;
use tree_sitter::Node;

/// Returns the exact support of each returned formal, or declines the whole
/// proof if a statement, binding, or exit falls outside the selector grammar.
pub(crate) fn extract(
    locator: &SinkSiteLocator<'_>,
    span: (usize, usize),
    params: &[String],
    lang: Lang,
) -> Option<Selector> {
    if !(1..=64).contains(&params.len()) || span.0 >= span.1 || span.1 > locator.bytes.len() {
        return None;
    }
    let function = locator
        .tree
        .root_node()
        .named_descendant_for_byte_range(span.0, span.1)?;
    if function.has_error() || function.byte_range() != (span.0..span.1) {
        return None;
    }
    let mut proof = Proof {
        params,
        lang,
        bytes: locator.bytes,
        allowed: 0,
        guards: Vec::new(),
        tested: [0; 3],
        returned: [0; 64],
    };
    proof.signature(function)?;
    let tail = matches!(lang, Lang::Rust | Lang::Ruby);
    let remaining = proof.walk(function.child_by_field_name("body")?, u8::MAX, 32, tail)?;
    if remaining != 0 || proof.guards.is_empty() {
        return None;
    }
    Some(Selector {
        arity: params.len(),
        guards: proof.guards,
        returns: proof
            .returned
            .into_iter()
            .enumerate()
            .filter(|&(_, bits)| bits != 0)
            .collect(),
    })
}

struct Proof<'a> {
    params: &'a [String],
    bytes: &'a [u8],
    lang: Lang,
    /// Formal positions eligible for truth tests.
    allowed: u64,
    guards: Vec<usize>,
    /// Valuations that have already tested each guard, including at joins.
    tested: [u8; 3],
    returned: [u8; 64],
}

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    (node.named_child_count() == 1)
        .then(|| node.named_child(0))
        .flatten()
}

fn unparen(mut node: Node<'_>) -> Option<Node<'_>> {
    while matches!(
        node.kind(),
        "parenthesized_expression" | "parenthesized_statements"
    ) {
        node = only_child(node)?;
    }
    Some(node)
}

fn direct_child(node: Node<'_>, kind: &str) -> bool {
    let mut c = node.walk();
    node.children(&mut c).any(|n| n.kind() == kind)
}

fn c_declarator(mut node: Node<'_>) -> Option<Node<'_>> {
    // C/C++ pointer and reference declarators can wrap both the function
    // name and parameter names. No arrays, packs or nested function types.
    for _ in 0..8 {
        node = match node.kind() {
            "pointer_declarator" => node.child_by_field_name("declarator")?,
            "reference_declarator" => only_child(node)?,
            _ => return Some(node),
        };
    }
    None
}

fn parameters(function: Node<'_>, lang: Lang) -> Option<Node<'_>> {
    let parent = function.parent()?;
    match (lang, function.kind(), parent.kind()) {
        (Lang::Python, "function_definition", "module") if function.child(0)?.kind() == "def" => {}
        (
            Lang::JavaScript | Lang::TypeScript,
            "function_declaration",
            "program" | "export_statement",
        ) if function.child(0)?.kind() == "function"
            && (parent.kind() == "program" || parent.parent()?.kind() == "program") => {}
        (Lang::Rust, "function_item", "source_file")
            if !direct_child(function, "function_modifiers")
                && !function
                    .prev_named_sibling()
                    .is_some_and(|n| n.kind() == "attribute_item") => {}
        (Lang::Go, "function_declaration", "source_file") => {}
        (Lang::Ruby, "method", "program") => {}
        (Lang::Php, "function_definition", "program")
            if !direct_child(function, "reference_modifier")
                && !direct_child(function, "attribute_list") => {}
        (Lang::Java, "method_declaration", "class_body") => {
            let modifiers = function.named_child(0)?;
            if modifiers.kind() != "modifiers"
                || !direct_child(modifiers, "static")
                || parent.parent()?.kind() != "class_declaration"
                || parent.parent()?.parent()?.kind() != "program"
            {
                return None;
            }
            let mut c = modifiers.walk();
            if modifiers.children(&mut c).any(|n| {
                !matches!(
                    n.kind(),
                    "static" | "private" | "protected" | "public" | "final"
                )
            }) {
                return None;
            }
        }
        (Lang::C | Lang::Cpp, "function_definition", "translation_unit") => {
            let d = c_declarator(function.child_by_field_name("declarator")?)?;
            if d.kind() != "function_declarator"
                || d.child_by_field_name("declarator")?.kind() != "identifier"
            {
                return None;
            }
            return d.child_by_field_name("parameters");
        }
        _ => return None,
    }
    function.child_by_field_name("name")?;
    function.child_by_field_name("parameters")
}

impl Proof<'_> {
    fn name(&self, node: Node<'_>) -> Option<&str> {
        let text = node.utf8_text(self.bytes).ok()?;
        match (self.lang, node.kind()) {
            (Lang::Php, "variable_name") => text.strip_prefix('$'),
            (Lang::Php, _) => None,
            (_, "identifier") => Some(text),
            _ => None,
        }
    }

    fn formal(&self, node: Node<'_>) -> Option<usize> {
        let name = self.name(node)?;
        self.params.iter().position(|p| p == name)
    }

    // C++ can invoke a copying constructor or conversion even on a bare
    // return. Restrict object types to standard strings. Volatile reads and
    // parameter attributes may carry effects in either C language.
    fn plain_c_type(&self, decl: Node<'_>) -> Option<()> {
        let mut c = decl.walk();
        for n in decl.named_children(&mut c) {
            match n.kind() {
                "attribute_specifier" | "attribute_declaration" => return None,
                "type_qualifier" if n.utf8_text(self.bytes).ok()? != "const" => return None,
                _ => {}
            }
        }
        if self.lang == Lang::Cpp {
            let ty = decl.child_by_field_name("type")?;
            if !matches!(ty.kind(), "primitive_type" | "sized_type_specifier")
                && !matches!(
                    ty.utf8_text(self.bytes).ok()?,
                    "std::string" | "std::string_view"
                )
            {
                return None;
            }
        }
        Some(())
    }

    /// Validate flattened formal positions against their original binding
    /// syntax. Defaults, rest arguments and destructuring change that mapping.
    fn signature(&mut self, function: Node<'_>) -> Option<()> {
        let list = parameters(function, self.lang)?;
        if matches!(self.lang, Lang::C | Lang::Cpp) {
            self.plain_c_type(function)?;
        }
        if direct_child(list, "...") {
            return None;
        }
        let mut position = 0;
        let mut cursor = list.walk();
        for param in list.named_children(&mut cursor) {
            let ty = param
                .child_by_field_name("type")
                .and_then(|n| n.utf8_text(self.bytes).ok());
            let (name, guard) = match (self.lang, param.kind()) {
                (Lang::Go, "parameter_declaration") => {
                    // A single Go declaration can bind several positions.
                    let mut c = param.walk();
                    let first = position;
                    for n in param.children_by_field_name("name", &mut c) {
                        self.bind(position, n, ty == Some("bool"))?;
                        position += 1;
                    }
                    if first == position {
                        return None;
                    }
                    continue;
                }
                (Lang::C | Lang::Cpp, "parameter_declaration") => {
                    self.plain_c_type(param)?;
                    let d = param.child_by_field_name("declarator")?;
                    let guard =
                        d.kind() == "identifier" && matches!(ty, Some("bool" | "_Bool" | "int"));
                    (c_declarator(d)?, guard)
                }
                (Lang::Java, "formal_parameter") => {
                    (param.child_by_field_name("name")?, ty == Some("boolean"))
                }
                (Lang::Rust, "parameter") => {
                    (param.child_by_field_name("pattern")?, ty == Some("bool"))
                }
                (Lang::Php, "simple_parameter")
                    if param.child_by_field_name("default_value").is_none()
                        && !direct_child(param, "reference_modifier")
                        && !direct_child(param, "attribute_list") =>
                {
                    (param.child_by_field_name("name")?, true)
                }
                (Lang::TypeScript, "required_parameter")
                    if param.child_by_field_name("value").is_none()
                        && !direct_child(param, "decorator") =>
                {
                    (param.child_by_field_name("pattern")?, true)
                }
                (Lang::Python, "typed_parameter") => (param.named_child(0)?, true),
                (Lang::Python | Lang::JavaScript | Lang::Ruby, "identifier") => (param, true),
                _ => return None,
            };
            self.bind(position, name, guard)?;
            position += 1;
        }
        (position == self.params.len()).then_some(())
    }

    fn bind(&mut self, position: usize, name: Node<'_>, guard: bool) -> Option<()> {
        // Checking the first matching index also excludes duplicate names.
        if self.formal(name)? != position {
            return None;
        }
        if guard {
            self.allowed |= 1 << position;
        }
        Some(())
    }

    fn branch_mask(&mut self, mut condition: Node<'_>, active: u8) -> Option<u8> {
        if condition.kind() == "condition_clause" {
            condition = only_child(condition)?;
        }
        condition = unparen(condition)?;
        let negated = matches!(
            condition.kind(),
            "unary" | "unary_expression" | "unary_op_expression" | "not_operator"
        );
        if negated {
            if !matches!(condition.child(0)?.kind(), "!" | "not") {
                return None;
            }
            condition = unparen(only_child(condition)?)?;
        }
        let index = self.formal(condition)?;
        if self.allowed & (1 << index) == 0 {
            return None;
        }
        let slot = self
            .guards
            .iter()
            .position(|&p| p == index)
            .unwrap_or_else(|| {
                self.guards.push(index);
                self.guards.len() - 1
            });
        let mask = *TRUE.get(slot)?;
        if self.tested[slot] & active != 0 {
            return None;
        }
        self.tested[slot] |= active;
        Some(if negated { !mask } else { mask })
    }

    fn value(&mut self, node: Node<'_>, active: u8, depth: u8) -> Option<()> {
        let depth = depth.checked_sub(1)?;
        let node = unparen(node)?;
        match node.kind() {
            "ternary_expression" | "conditional_expression" | "conditional"
                if node.named_child_count() == 3 =>
            {
                // Python puts the selected value before the condition.
                let (test, yes) = if self.lang == Lang::Python {
                    (1, 0)
                } else {
                    (0, 1)
                };
                let mask = self.branch_mask(node.named_child(test)?, active)?;
                self.value(node.named_child(yes)?, active & mask, depth)?;
                self.value(node.named_child(2)?, active & !mask, depth)?;
            }
            "if_expression" | "if" | "unless" => {
                // An explicit return of an if-expression cannot fall through.
                if self.walk(node, active, depth, true)? != 0 {
                    return None;
                }
            }
            _ => self.returned[self.formal(node)?] |= active,
        }
        Some(())
    }

    /// Return the valuations that fall through the statement. Only a final
    /// expression in a Rust or Ruby return position contributes a value.
    fn walk(&mut self, node: Node<'_>, mut active: u8, depth: u8, tail: bool) -> Option<u8> {
        let depth = depth.checked_sub(1)?;
        if active == 0 {
            return None;
        }
        match node.kind() {
            "block" | "statement_block" | "compound_statement" | "statement_list"
            | "body_statement" | "then" | "else" | "else_clause" | "colon_block" => {
                let mut c = node.walk();
                let mut statements = node
                    .named_children(&mut c)
                    .filter(|n| !matches!(n.kind(), "comment" | "line_comment" | "block_comment"))
                    .peekable();
                while let Some(stmt) = statements.next() {
                    active = self.walk(stmt, active, depth, tail && statements.peek().is_none())?;
                }
                Some(active)
            }
            "expression_statement" if self.lang == Lang::Rust => self.walk(
                only_child(node)?,
                active,
                depth,
                tail && !direct_child(node, ";"),
            ),
            "if_statement" | "if_expression" | "if" | "elsif" | "unless" | "if_modifier"
            | "unless_modifier" => {
                // Python elif and PHP elseif are siblings of the final else.
                // A taken arm falls through to the next statement, never to
                // the next test in this chain.
                let mut left = 0;
                let mut expected = 1;
                let mut c = node.walk();
                let alternatives = node.children_by_field_name("alternative", &mut c);
                for arm in std::iter::once(node).chain(alternatives) {
                    expected += 1;
                    if arm != node && !matches!(arm.kind(), "elif_clause" | "else_if_clause") {
                        left |= self.walk(arm, active, depth, tail)?;
                        active = 0;
                        continue;
                    }
                    if arm != node && arm.named_child_count() != 2 {
                        return None;
                    }
                    let cond = arm.child_by_field_name("condition")?;
                    let yes = arm
                        .child_by_field_name("consequence")
                        .or_else(|| arm.child_by_field_name("body"))?;
                    let mut mask = self.branch_mask(cond, active)?;
                    if matches!(arm.kind(), "unless" | "unless_modifier") {
                        mask = !mask;
                    }
                    left |= self.walk(yes, active & mask, depth, tail)?;
                    active &= !mask;
                }
                // Reject unaccounted statements such as Go initializers.
                (node.named_child_count() == expected).then_some(left | active)
            }
            "return_statement" | "return_expression" | "return" => {
                let mut value = only_child(node)?;
                // A Go/Ruby return wraps even a single value in a list.
                // In Python a trailing comma means a one-element tuple.
                if matches!(
                    (self.lang, value.kind()),
                    (Lang::Go, "expression_list") | (Lang::Ruby, "argument_list")
                ) && value.child_count() == 1
                {
                    value = only_child(value)?;
                }
                self.value(value, active, depth)?;
                Some(0)
            }
            _ if tail => {
                self.value(node, active, depth)?;
                Some(0)
            }
            _ => None,
        }
    }
}
